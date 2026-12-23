use super::{Hit, Value, list, required};
use anyhow::{Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};

struct Cmd<'a> {
    op: &'a str,
    args: Vec<&'a str>,
    flags: Vec<&'a str>,
    line: Option<u64>,
}

fn rx(pattern: &str) -> regex::bytes::Regex {
    regex::bytes::RegexBuilder::new(pattern)
        .unicode(false)
        .build()
        .expect("static pattern")
}

macro_rules! regex {
    ($pattern:expr) => {{
        static RE: std::sync::LazyLock<regex::bytes::Regex> =
            std::sync::LazyLock::new(|| rx($pattern));
        &*RE
    }};
}

const SECRET_ENVS: [&str; 19] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_ID",
    "AZURE_CLIENT_SECRET",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "OPENAI_API_KEY",
    "HF_TOKEN",
    "DIGITALOCEAN_ACCESS_TOKEN",
    "DOCKERHUB_PASSWORD",
    "FIREBASE_TOKEN",
    "CI_DEPLOY_PASSWORD",
    "GOOGLE_API_KEY",
    "LANGSMITH_API_KEY",
    "LANGCHAIN_API_KEY",
    "HEROKU_API_KEY",
];
const SECRET_FILE_ENVS: [&str; 3] = [
    "AWS_CONFIG_FILE",
    "HF_TOKEN_PATH",
    "GOOGLE_APPLICATION_CREDENTIALS",
];

// Rego `trim_left` removes any leading characters in the cutset, not a prefix.
fn trim_left<'a>(s: &'a str, cutset: &str) -> &'a str {
    s.trim_start_matches(|c| cutset.contains(c))
}

// DS031 `is_secret`, with no extra `ds031.included_envs`.
fn secret(name: &str) -> bool {
    let env = SECRET_ENVS.contains(&name)
        || ["VITE_", "REACT_APP_"]
            .iter()
            .any(|p| SECRET_ENVS.contains(&trim_left(name, p)));
    env || !SECRET_FILE_ENVS.contains(&name)
        && regex!(r"(?i)(?:_|^)(?:apikey|auth|credential|credentials|key|password|pword|passwd|secret|token|usr|psw)(?:_|$)")
            .is_match(name.as_bytes())
        && !regex!(r"(?i)(?:_|^)(?:public)(?:_|$)").is_match(name.as_bytes())
}

fn parse_tag(name: &str) -> (&str, &str) {
    match name.rsplit_once(':') {
        Some((image, tag)) if !tag.contains('/') => (image, tag),
        _ => (name, "latest"),
    }
}

// DS001 `eval_string`: OPA replaces every reference at once, so keys must not prefix each other.
fn substitute(s: &str, vars: &BTreeMap<&str, &str>) -> Result<String> {
    let pattern = regex!(r"\$\{[^}]+\}|\$[a-zA-Z_][a-zA-Z0-9_]*");
    let refs: BTreeSet<&str> = pattern
        .find_iter(s.as_bytes())
        .map(|m| &s[m.range()])
        .collect();
    for a in &refs {
        ensure!(!refs.iter().any(|b| a != b && b.starts_with(a)));
    }
    // Go's replacer makes one pass and, with prefix-free keys, matches at most one per position.
    let mut out = String::new();
    let mut rest = s;
    while !rest.is_empty() {
        if let Some(r) = refs.iter().find(|r| rest.starts_with(**r)) {
            let name = r
                .strip_prefix("${")
                .and_then(|n| n.strip_suffix('}'))
                .unwrap_or(&r[1..]);
            out.push_str(vars.get(name).copied().unwrap_or(""));
            rest = &rest[r.len()..];
        } else {
            let c = rest.chars().next().unwrap();
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    Ok(out)
}

fn ending_with_var(s: &str) -> bool {
    regex!(r"\$\{[^}]+\}|\$[a-zA-Z_][a-zA-Z0-9_]*")
        .find_iter(s.as_bytes())
        .any(|m| s.ends_with(&s[m.range()]))
}

// The `\s+as\s+` split that DS006 and DS012 apply to a lowered stage name.
fn alias(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let parts: Vec<_> = regex!(r"\s+as\s+").split(lower.as_bytes()).collect();
    match parts.as_slice() {
        [_, alias] => Some(String::from_utf8_lossy(alias).into_owned()),
        _ => None,
    }
}

// `startswith(cmd[0], prefix)` with the `in` or two-argument forms of DS005 and DS011.
fn hashed(args: &[&str], prefix: &str, two: bool) -> bool {
    args.first().is_some_and(|a| a.starts_with(prefix))
        && (args.len() == 3 && args[1] == "in" || two && args.len() == 2)
}

/// The hits, and whether DS001 fails to evaluate, which Trivy applies to the whole batch.
pub(super) fn checks(commands: &[Value]) -> Result<(Vec<Hit>, bool)> {
    let mut cmds = Vec::new();
    for cmd in commands {
        let args = match &cmd["args"] {
            Value::Null => Vec::new(),
            _ => list(cmd, "args")?
                .iter()
                .map(|a| a.as_str().ok_or_else(|| anyhow::anyhow!("argument")))
                .collect::<Result<Vec<_>>>()?,
        };
        let flags = match &cmd["flags"] {
            Value::Null => Vec::new(),
            _ => list(cmd, "flags")?
                .iter()
                .map(|a| a.as_str().ok_or_else(|| anyhow::anyhow!("flag")))
                .collect::<Result<Vec<_>>>()?,
        };
        // Go's `\s` differs from Rust's only on a vertical tab; anything non-ASCII stays with Trivy.
        ensure!(
            args.iter()
                .chain(&flags)
                .all(|s| s.is_ascii() && !s.contains('\x0b'))
        );
        let line = cmd["line"].as_u64();
        ensure!(line.is_some());
        cmds.push(Cmd {
            op: required(cmd, "cmd")?,
            args,
            flags,
            line,
        });
    }
    // BuildKit allows only ARG before the first FROM; Trivy keeps them as a stage without a FROM.
    let first = cmds.iter().position(|c| c.op == "from");
    let first = first.ok_or_else(|| anyhow::anyhow!("no FROM"))?;
    ensure!(cmds[..first].iter().all(|c| c.op == "arg"));
    let mut globals = BTreeMap::new();
    let mut latest_failed = false;
    for c in &cmds[..first] {
        let raw = *c.args.first().ok_or_else(|| anyhow::anyhow!("arg"))?;
        let parts: Vec<_> = regex!(r"\s*=\s*").split(raw.as_bytes()).collect();
        let (name, value) = match parts.as_slice() {
            [name, value] => (
                std::str::from_utf8(name)?,
                std::str::from_utf8(value)?.trim_matches('"'),
            ),
            _ => (raw, ""),
        };
        // Conflicting defaults make OPA's object comprehension fail.
        latest_failed |= globals.insert(name, value).is_some_and(|old| old != value);
    }
    let mut hits = Vec::new();
    let mut flag = |id, line| hits.push(("DS", id, line));
    let mut stages: Vec<(&str, Vec<&Cmd>)> = Vec::new();
    for (i, c) in cmds.iter().enumerate().skip(first) {
        if c.op == "from" {
            let name = commands[i]["name"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("stage name"))?;
            stages.push((name, Vec::new()));
        }
        stages.last_mut().unwrap().1.push(c);
    }
    let aliases: BTreeSet<&str> = stages
        .iter()
        .filter_map(|(_, c)| match c[0].args.as_slice() {
            [_, keyword, alias] if keyword.eq_ignore_ascii_case("as") => Some(*alias),
            _ => None,
        })
        .collect();
    for (_, c) in &stages {
        let from = c[0];
        ensure!(matches!(from.args.len(), 1 | 3));
        // `resolve_alias` would return two aliases.
        latest_failed |= from.args.len() == 3 && from.args[0].eq_ignore_ascii_case("as");
        if latest_failed {
            continue;
        }
        let reference = from.args[0];
        let tagged = if reference.contains('$') {
            let resolved = substitute(reference, &globals)?;
            let (image, tag) = parse_tag(&resolved);
            (!ending_with_var(&resolved) || !tag.contains('$'))
                .then(|| (image.to_owned(), tag.to_owned()))
        } else {
            let (image, tag) = parse_tag(reference);
            Some((image.to_owned(), tag.to_owned()))
        };
        if let Some((image, tag)) = tagged
            && !matches!(image.as_str(), "scratch" | "")
            && !aliases.contains(image.as_str())
            && tag == "latest"
        {
            flag(1, from.line);
        }
    }
    let users: Vec<_> = cmds.iter().filter(|c| c.op == "user").collect();
    match users.last() {
        None => flag(2, None),
        Some(user) => {
            let name = *user.args.first().ok_or_else(|| anyhow::anyhow!("user"))?;
            let root = |id: &str| {
                name == id
                    || name
                        .strip_prefix(id)
                        .and_then(|s| s.strip_prefix(':'))
                        .is_some_and(|g| !g.is_empty())
            };
            if root("root") || root("0") {
                flag(2, user.line);
            }
        }
    }
    // DS012: stages whose lowered names differ but share an alias.
    let named: Vec<_> = stages
        .iter()
        .filter_map(|(name, c)| {
            let lower = name.to_ascii_lowercase();
            lower
                .contains(" as ")
                .then(|| (alias(name), lower, c[0].line))
        })
        .collect();
    let mut duplicate = BTreeSet::new();
    for (a, (alias_a, name_a, line_a)) in named.iter().enumerate() {
        for (alias_b, name_b, line_b) in &named[a + 1..] {
            ensure!(line_a < line_b);
            if alias_a.is_some() && alias_a == alias_b && name_a != name_b {
                duplicate.insert(*line_a);
            }
        }
    }
    for line in duplicate {
        flag(12, line);
    }
    let healthchecks = cmds.iter().filter(|c| c.op == "healthcheck").count();
    if healthchecks == 0 {
        flag(26, None);
    }
    let last = stages.len() - 1;
    for (index, (name, stage)) in stages.iter().enumerate() {
        let mut counts = BTreeMap::new();
        let current = alias(name);
        let (mut wget, mut curl) = (Vec::new(), false);
        for c in stage {
            let args = c.args.as_slice();
            match c.op {
                "cmd" | "entrypoint" | "healthcheck" => {
                    let n = counts.entry(c.op).or_insert(0);
                    *n += 1;
                    if *n == 2 {
                        flag(
                            match c.op {
                                "cmd" => 16,
                                "entrypoint" => 7,
                                _ => 23,
                            },
                            c.line,
                        );
                    }
                }
                "maintainer" => flag(22, c.line),
                "expose" => {
                    let mut high = BTreeSet::new();
                    for port in args {
                        let number = port.split('/').next().unwrap();
                        // `to_number` fails on a variable, so OPA skips it; other forms stay with Trivy.
                        if number.starts_with('$') {
                            continue;
                        }
                        ensure!(!number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()));
                        let value = number.trim_start_matches('0');
                        if value.len() > 5 || value.parse::<u32>().unwrap_or(0) > 65535 {
                            high.insert(value);
                        }
                    }
                    ensure!(high.len() <= 1);
                    if !high.is_empty() {
                        flag(8, c.line);
                    }
                    if args
                        .iter()
                        .any(|p| matches!(*p, "22" | "22/tcp" | "22/udp"))
                    {
                        flag(4, c.line);
                    }
                }
                "workdir" => {
                    let dir = *args.first().ok_or_else(|| anyhow::anyhow!("workdir"))?;
                    if !absolute(dir) {
                        flag(9, c.line);
                    }
                    let trimmed = dir.trim_matches('"');
                    if ["/proc/", "/boot/", "/dev/", "/initrd/", "/lost+found/"]
                        .iter()
                        .any(|d| trimmed.starts_with(d))
                    {
                        flag(30, c.line);
                    }
                }
                "add" => {
                    let joined = args.join(" ");
                    if [".tar", "http://", "https://", "git@"]
                        .iter()
                        .all(|s| !joined.contains(s))
                        && ["file:", "multi:", "dir:"]
                            .iter()
                            .all(|p| !hashed(args, p, true))
                    {
                        flag(5, c.line);
                    }
                }
                "copy" => {
                    let mut from = BTreeSet::new();
                    for f in &c.flags {
                        if f.contains("--from=") {
                            let target = f.split('=').nth(1).unwrap_or_default();
                            if current
                                .as_deref()
                                .is_some_and(|a| a == target.to_ascii_lowercase())
                            {
                                from.insert(target);
                            }
                        }
                    }
                    ensure!(from.len() <= 1);
                    if !from.is_empty() {
                        flag(6, c.line);
                    }
                    let sources: Vec<_> = args
                        .iter()
                        .copied()
                        .filter(|a| !a.starts_with("--"))
                        .collect();
                    if sources.len() > 2
                        && !hashed(&sources, "file:", false)
                        && !hashed(&sources, "multi:", false)
                        && !sources.last().unwrap().ends_with('/')
                    {
                        flag(11, c.line);
                    }
                    if index == last
                        && args.len() == 2
                        && SECRET_FILE_ENVS.contains(&args[1].strip_prefix('$').unwrap_or(args[1]))
                    {
                        flag(31, c.line);
                    }
                }
                "arg" | "env" if index == last => {
                    let mut names = BTreeSet::new();
                    for value in args {
                        let parts: Vec<_> = if c.op == "arg" {
                            value.split('=').collect()
                        } else {
                            vec![value]
                        };
                        let name = match parts.as_slice() {
                            [name] => name,
                            [name, default] => {
                                ensure!(default.is_empty() || !SECRET_FILE_ENVS.contains(name));
                                name
                            }
                            _ => continue,
                        };
                        // An ENV default isn't decoded, so a secret file path stays with Trivy.
                        ensure!(c.op == "arg" || !SECRET_FILE_ENVS.contains(name));
                        if secret(name) {
                            names.insert(*name);
                        }
                    }
                    ensure!(names.len() <= 1);
                    if !names.is_empty() {
                        flag(31, c.line);
                    }
                }
                "run" => {
                    run(c, &mut flag)?;
                    if args.len() == 1 {
                        let parts: Vec<_> = regex!(r"\s*&&\s*").split(args[0].as_bytes()).collect();
                        let uses = |tool: &str| {
                            parts.iter().any(|p| {
                                let p = String::from_utf8_lossy(p);
                                !p.contains("install ")
                                    && p.trim_start_matches(GO_SPACE).starts_with(tool)
                            })
                        };
                        if uses("wget") {
                            wget.push(c.line);
                        }
                        curl |= uses("curl");
                    } else if args.len() > 1 {
                        // An exec-form `curl` counts, but OPA can't index an exec-form `wget` result.
                        curl |= args[0] == "curl";
                    }
                    if index == last
                        && !c.flags.iter().any(|f| f.starts_with("--mount=type=secret"))
                        && args.iter().any(|v| {
                            [
                                regex!("aws configure set aws_access_key_id"),
                                regex!("aws configure set aws_secret_access_key"),
                                regex!("gcloud auth activate-service-account"),
                                regex!(r"az login.*(?:-p|--password|--federated-token)\s"),
                                regex!(r"doctl auth init.*(?:-t|--access-token)\s"),
                            ]
                            .iter()
                            .any(|r| r.is_match(v.as_bytes()))
                        })
                    {
                        flag(31, c.line);
                    }
                }
                "from" | "user" | "arg" | "env" | "label" | "volume" | "stopsignal" | "shell" => {}
                _ => bail!("unsupported instruction"),
            }
        }
        if curl {
            for line in wget {
                flag(14, line);
            }
        }
    }
    if latest_failed {
        hits.retain(|h| h.1 != 1);
    }
    Ok((hits, latest_failed))
}

const GO_SPACE: [char; 5] = ['\t', '\n', '\x0c', '\r', ' '];

// DS009: `^["']?(/[A-z0-9-_+]*)|([A-z0-9-_+]:\\.*)|(\$[{}A-z0-9-_+].*)`, with Go's
// unanchored second and third alternatives.
fn absolute(dir: &str) -> bool {
    let word = |b: u8| (b'A'..=b'z').contains(&b) || b.is_ascii_digit() || b"-_+".contains(&b);
    let b = dir.as_bytes();
    dir.strip_prefix(['"', '\''])
        .unwrap_or(dir)
        .starts_with('/')
        || b.windows(3)
            .any(|w| word(w[0]) && w[1] == b':' && w[2] == b'\\')
        || b.windows(2)
            .any(|w| w[0] == b'$' && (word(w[1]) || b"{}".contains(&w[1])))
}

// Policies that read RUN text: regular expressions on the raw value, or shell words.
fn run(c: &Cmd, flag: &mut impl FnMut(u16, Option<u64>)) -> Result<()> {
    let args = c.args.as_slice();
    let Some(first) = args.first() else {
        return Ok(());
    };
    let joined = args.join(" ");
    let mut ids = BTreeSet::new();
    if args.len() == 1
        && first
            .split("&&")
            .any(|p| p.trim_start_matches(GO_SPACE).starts_with("sudo"))
    {
        ids.insert(10);
    }
    if args.iter().any(|v| {
        regex!(r"\s*&&\s*")
            .split(v.as_bytes())
            .any(|p| p.starts_with(b"cd "))
    }) {
        ids.insert(13);
    }
    let apt = regex!(r"apt-get (-(-)?[a-zA-Z]+ *)*install(-(-)?[a-zA-Z]+ *)*");
    if apt.is_match(joined.as_bytes()) {
        static FORMS: std::sync::LazyLock<[Vec<regex::bytes::Regex>; 2]> =
            std::sync::LazyLock::new(|| {
                let flags = r"\s*(-(-)?[a-zA-Z]+\s*)*";
                let pkgs = r"([a-z\d][a-z\d+\-.]+(?:=[\w.+\-~:]+)?\s*)*";
                [
                    r"((-([a-xzA-XZ])*y([a-xzA-XZ])*)|(--yes)|(--assume-yes))",
                    "--no-install-recommends",
                ]
                .map(|wanted| {
                    let combined = format!("{flags}{wanted}{flags}");
                    [
                        format!("apt-get{combined}install"),
                        format!("apt-get{flags}install{combined}"),
                        format!("apt-get{flags}install{flags}{pkgs}{combined}"),
                    ]
                    .iter()
                    .map(|p| rx(p))
                    .collect()
                })
            });
        for (id, forms) in [21, 29].into_iter().zip(FORMS.iter()) {
            if !forms.iter().any(|r| r.is_match(joined.as_bytes())) {
                ids.insert(id);
            }
        }
    }
    // DS019, DS020 and DS027 read only the first value and need a final clean.
    for (id, install, clean) in [
        (
            19,
            regex!(
                r"(dnf install)|(dnf in)|(dnf reinstall)|(dnf rei)|(dnf install-n)|(dnf install-na)|(dnf install-nevra)"
            ),
            regex!(
                r"(dnf install)|(dnf in)|(dnf reinstall)|(dnf rei)|(dnf install-n)|(dnf install-na)|(dnf install-nevra)|(dnf clean all)"
            ),
        ),
        (
            20,
            regex!(
                r"(zypper in)|(zypper remove)|(zypper rm)|(zypper source-install)|(zypper si)|(zypper patch)|(zypper (-(-)?[a-zA-Z]+ *)*install)"
            ),
            regex!(
                r"(zypper in)|(zypper remove)|(zypper rm)|(zypper source-install)|(zypper si)|(zypper patch)|(zypper (-(-)?[a-zA-Z]+ *)*install)|(zypper clean)|(zypper cc)"
            ),
        ),
        (
            27,
            regex!(r"(microdnf install)|(microdnf reinstall)"),
            regex!(r"(microdnf install)|(microdnf reinstall)|(microdnf clean all)"),
        ),
    ] {
        if install.is_match(first.as_bytes()) {
            let last = clean
                .find_iter(first.as_bytes())
                .last()
                .map(|m| m.as_bytes());
            let cleaned = match id {
                20 => matches!(last, Some(b"zypper clean" | b"zypper cc")),
                19 => last == Some(b"dnf clean all"),
                _ => last == Some(b"microdnf clean all"),
            };
            if !cleaned {
                ids.insert(id);
            }
        }
    }
    // DS015, DS017 and DS025 use Trivy's shell parser. Without a package manager's name
    // none can match, so its parse is only needed then. A parse error makes all three undefined.
    if ["apt", "yum", "apk", "dnf", "zypper"]
        .iter()
        .any(|m| joined.contains(m))
    {
        let words = shell(&joined)?.unwrap_or_default();
        let indexes = |managers: &[&str], verbs: &[&str]| -> Vec<usize> {
            words
                .iter()
                .enumerate()
                .filter(|(_, w)| {
                    w.iter().enumerate().any(|(i, m)| {
                        managers.contains(&m.as_str())
                            && w[i + 1..].iter().any(|v| verbs.contains(&v.as_str()))
                    })
                })
                .map(|(idx, _)| idx)
                .collect()
        };
        let installs = [
            "upgrade",
            "install",
            "source-install",
            "reinstall",
            "groupinstall",
            "localinstall",
            "add",
        ];
        for managers in [
            &["apt-get", "apt"][..],
            &["yum"],
            &["apk"],
            &["dnf"],
            &["zypper"],
        ] {
            let updates = indexes(managers, &["update", "up"]);
            let added = indexes(managers, &installs);
            if !updates.is_empty() && !updates.iter().any(|u| added.iter().any(|i| u < i)) {
                ids.insert(17);
            }
        }
        let yum = indexes(&["yum"], &["install"]);
        let all: Vec<_> = (0..words.len())
            .filter(|&i| words[i].iter().any(|w| w == "all"))
            .collect();
        if let Some(install) = yum.last()
            && all.last().is_none_or(|clean| install >= clean)
        {
            ids.insert(15);
        }
        if words.iter().any(|w| {
            w[0] == "apk"
                && w.iter()
                    .filter(|t| !t.starts_with('-'))
                    .nth(1)
                    .map(String::as_str)
                    == Some("add")
                && !w.iter().any(|t| t == "--no-cache")
        }) {
            ids.insert(25);
        }
    }
    for id in ids {
        flag(id, c.line);
    }
    Ok(())
}

/// The calls `sh.parse_commands` finds with mvdan.cc/sh in its Bash mode, outer calls before the
/// ones nested in their words. Words are the source text, which the printer can reformat only
/// inside an expansion. `None` when that parser provably rejects the text, as it does the `; ;`
/// Trivy makes of a blank heredoc line. Arrays, functions, `[[`, process substitution and other
/// syntax not reproduced here are errors, so the file stays with Trivy.
fn shell(text: &str) -> Result<Option<Vec<Vec<String>>>> {
    ensure!(text.is_ascii() && !text.contains(['\0', '\r']));
    // An escaped newline can join two words, and isn't one after an escaped backslash.
    ensure!(!regex!(r"[^ \t\n\\]\\\n[^ \t\n]|\\\\\\\n").is_match(text.as_bytes()));
    let mut shell = Shell {
        text,
        i: 0,
        depth: 0,
        calls: Vec::new(),
        heredocs: Vec::new(),
        invalid: false,
    };
    let read = shell.list(&[]);
    if shell.invalid {
        return Ok(None);
    }
    read?;
    ensure!(shell.i == text.len() && shell.heredocs.is_empty());
    Ok(Some(shell.calls))
}

struct Shell<'a> {
    text: &'a str,
    i: usize,
    depth: usize,
    calls: Vec<Vec<String>>,
    /// Here-documents whose bodies start after the next newline.
    heredocs: Vec<ShellHeredoc<'a>>,
    invalid: bool,
}

struct ShellHeredoc<'a> {
    end: &'a str,
    quoted: bool,
    tabs: bool,
    /// The number of calls up to the end of its command.
    calls: usize,
}

impl<'a> Shell<'a> {
    fn peek(&self, n: usize) -> u8 {
        self.text.as_bytes().get(self.i + n).copied().unwrap_or(0)
    }

    fn space(&mut self) {
        loop {
            match (self.peek(0), self.peek(1)) {
                (b' ' | b'\t', _) => self.i += 1,
                (b'\\', b'\n') => self.i += 2,
                (b'#', _) => {
                    let line = self.line();
                    self.i += line.len();
                    // Unlike Bash, mvdan.cc/sh continues a comment line after a backslash.
                    if self.peek(0) == b'\n' && line.ends_with('\\') && !line.ends_with("\\\\") {
                        self.i += 1;
                    }
                }
                _ => break,
            }
        }
    }

    /// Skips blanks, comments and newlines, and the here-documents a newline starts.
    fn newlines(&mut self) -> Result<bool> {
        let mut found = false;
        loop {
            self.space();
            if self.peek(0) != b'\n' {
                return Ok(found);
            }
            found = true;
            let calls = self.calls.len();
            for doc in std::mem::take(&mut self.heredocs) {
                self.body_text(&doc)?;
                // Its commands belong right after its own command's.
                ensure!(self.calls.len() == calls || doc.calls == calls);
            }
            self.i += usize::from(self.peek(0) == b'\n');
        }
    }

    /// A here-document's body, from the newline before it to its end word.
    fn body_text(&mut self, doc: &ShellHeredoc) -> Result<()> {
        let mut joined = false;
        loop {
            ensure!(self.peek(0) == b'\n');
            self.i += 1;
            let line = self.line();
            let end = if doc.tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if !joined && end == doc.end {
                self.i += line.len();
                return Ok(());
            }
            if doc.quoted {
                self.i += line.len();
                continue;
            }
            joined = false;
            loop {
                match (self.peek(0), self.peek(1)) {
                    (0 | b'\n', _) => break,
                    (b'\\', b'\n') => {
                        self.i += 1;
                        joined = true;
                        break;
                    }
                    (b'\\', next) => {
                        ensure!(next != 0);
                        self.i += 2;
                    }
                    (b'$' | b'`', _) => {
                        self.part(true)?;
                        // mvdan.cc/sh would end the body here.
                        ensure!(self.line() != doc.end);
                    }
                    _ => self.i += 1,
                }
            }
        }
    }

    fn line(&self) -> &'a str {
        let rest = &self.text[self.i..];
        &rest[..rest.find('\n').unwrap_or(rest.len())]
    }

    /// A `;` where Trivy's parser needs a statement.
    fn invalid(&mut self) -> Result<()> {
        if self.peek(0) == b';' && !b";&|".contains(&self.peek(1)) {
            self.invalid = true;
            bail!("no statement before `;`");
        }
        Ok(())
    }

    /// The word here if it has no quotes or expansions, as reserved words must.
    fn literal(&self) -> &'a str {
        let rest = &self.text[self.i..];
        let end = rest
            .find([
                ' ', '\t', '\n', ';', '&', '|', '<', '>', '(', ')', '\'', '"', '$', '`',
            ])
            .unwrap_or(rest.len());
        match rest.as_bytes().get(end) {
            Some(b'\'' | b'"' | b'$' | b'`') => "",
            Some(b'\n') => rest[..end].strip_suffix('\\').unwrap_or(&rest[..end]),
            _ => &rest[..end],
        }
    }

    fn reserved(&mut self, word: &str) -> Result<()> {
        self.space();
        ensure!(self.literal() == word);
        self.i += word.len();
        Ok(())
    }

    fn token(&mut self, c: u8) -> Result<()> {
        self.space();
        ensure!(self.peek(0) == c);
        self.i += 1;
        Ok(())
    }

    /// Whether any statement came before the end, a `)`, a `;;` or a word in `stops`.
    fn list(&mut self, stops: &[&str]) -> Result<bool> {
        self.depth += 1;
        ensure!(self.depth <= 64);
        let (mut any, mut separated) = (false, true);
        loop {
            separated |= self.newlines()?;
            if matches!(self.peek(0), 0 | b')')
                || self.text[self.i..].starts_with(";;")
                || stops.contains(&self.literal())
            {
                self.depth -= 1;
                return Ok(any);
            }
            self.invalid()?;
            ensure!(separated);
            self.statement()?;
            any = true;
            self.space();
            separated = match (self.peek(0), self.peek(1)) {
                (b';', b'&' | b'|') => bail!("case operator"),
                (b';', next) => next != b';',
                (b'&', _) => true,
                _ => false,
            };
            self.i += usize::from(separated);
        }
    }

    fn body(&mut self, stops: &[&str]) -> Result<()> {
        ensure!(self.list(stops)?);
        Ok(())
    }

    fn statement(&mut self) -> Result<()> {
        loop {
            self.space();
            if self.literal() == "!" {
                self.i += 1;
                // `!(` starts a pattern.
                ensure!(self.peek(0) != b'(');
            }
            self.command()?;
            self.space();
            while self.peek(0) == b'|' && self.peek(1) != b'|' {
                self.i += if self.peek(1) == b'&' { 2 } else { 1 };
                self.space();
                self.invalid()?;
                self.command()?;
                self.space();
            }
            if !["&&", "||"]
                .iter()
                .any(|op| self.text[self.i..].starts_with(op))
            {
                return Ok(());
            }
            self.i += 2;
            self.space();
            self.invalid()?;
        }
    }

    fn command(&mut self) -> Result<()> {
        // A redirect's nested calls come after the command's own.
        let mut redirects = Vec::new();
        self.space();
        let start = self.i;
        while self.redirect(&mut redirects)? {
            self.space();
        }
        let word = self.literal();
        let simple = match word {
            "{" | "if" | "while" | "until" | "for" | "case" | "declare" | "local" | "export"
            | "readonly" | "typeset" | "nameref" => false,
            "then" | "elif" | "fi" | "do" | "done" | "esac" | "}" | "!" | "[[" | "]]" | "let"
            | "function" | "time" | "coproc" | "select" => bail!("unsupported command"),
            _ => self.peek(0) != b'(',
        };
        if simple {
            self.simple(&mut redirects)?;
            ensure!(self.i > start);
        } else {
            ensure!(self.i == start);
            self.i += word.len();
            self.compound(word)?;
            self.space();
            while self.redirect(&mut redirects)? {
                self.space();
            }
        }
        // A redirect's commands and a body's are in source order.
        let nested = !redirects.is_empty();
        self.calls.append(&mut redirects);
        for doc in &mut self.heredocs {
            if doc.calls == usize::MAX && !nested {
                doc.calls = self.calls.len();
            }
        }
        Ok(())
    }

    fn compound(&mut self, word: &str) -> Result<()> {
        match word {
            "" => {
                self.token(b'(')?;
                ensure!(self.peek(0) != b'(' && self.heredocs.is_empty());
                self.body(&[])?;
                ensure!(self.heredocs.is_empty());
                self.token(b')')
            }
            "{" => {
                self.body(&["}"])?;
                self.reserved("}")
            }
            "if" => {
                loop {
                    self.body(&["then"])?;
                    self.reserved("then")?;
                    self.body(&["elif", "else", "fi"])?;
                    if self.literal() != "elif" {
                        break;
                    }
                    self.i += 4;
                }
                if self.literal() == "else" {
                    self.i += 4;
                    self.body(&["fi"])?;
                }
                self.reserved("fi")
            }
            "while" | "until" => {
                self.body(&["do"])?;
                self.reserved("do")?;
                self.body(&["done"])?;
                self.reserved("done")
            }
            "for" => {
                self.space();
                let variable = self.literal();
                ensure!(name(variable.as_bytes()));
                self.i += variable.len();
                self.space();
                if self.literal() == "in" {
                    self.i += 2;
                    self.space();
                    while !self.stopped() {
                        self.word()?;
                        self.space();
                    }
                }
                if self.peek(0) == b';' {
                    self.i += 1;
                }
                self.reserved("do")?;
                self.body(&["done"])?;
                self.reserved("done")
            }
            "case" => {
                self.space();
                self.word()?;
                self.reserved("in")?;
                loop {
                    self.space();
                    if self.literal() == "esac" {
                        break;
                    }
                    if self.peek(0) == b'(' {
                        self.i += 1;
                    }
                    loop {
                        self.space();
                        self.word()?;
                        self.space();
                        if self.peek(0) != b'|' {
                            break;
                        }
                        self.i += 1;
                    }
                    self.token(b')')?;
                    self.list(&["esac"])?;
                    if !self.text[self.i..].starts_with(";;") {
                        break;
                    }
                    ensure!(self.peek(2) != b'&');
                    self.i += 2;
                }
                self.reserved("esac")
            }
            // A declaration builtin is a DeclClause, not a call.
            _ => {
                self.space();
                while !self.stopped() && !self.redirects() {
                    let word = self.word()?;
                    if let Some(key) = assignment(word)? {
                        ensure!(key || word.starts_with('=') || word.contains('{'));
                    }
                    self.space();
                }
                Ok(())
            }
        }
    }

    fn simple(&mut self, redirects: &mut Vec<Vec<String>>) -> Result<()> {
        let at = self.calls.len();
        let mut words = Vec::new();
        loop {
            self.space();
            if self.redirect(redirects)? {
                continue;
            }
            if self.stopped() {
                break;
            }
            let word = self.word()?;
            if !words.is_empty() || assignment(word)? != Some(true) {
                words.push(word.to_owned());
            }
        }
        if !words.is_empty() {
            self.calls.insert(at, words);
        }
        Ok(())
    }

    fn stopped(&self) -> bool {
        matches!(self.peek(0), 0 | b'\n' | b';' | b'&' | b'|' | b')')
    }

    fn redirects(&self) -> bool {
        let rest = self.text[self.i..].trim_start_matches(|c: char| c.is_ascii_digit());
        rest.starts_with(['<', '>']) || self.text[self.i..].starts_with("&>")
    }

    fn redirect(&mut self, nested: &mut Vec<Vec<String>>) -> Result<bool> {
        if !self.redirects() {
            return Ok(false);
        }
        while self.peek(0).is_ascii_digit() {
            self.i += 1;
        }
        if self.text[self.i..].starts_with("<<") {
            ensure!(self.peek(2) != b'<');
            let tabs = self.peek(2) == b'-';
            self.i += if tabs { 3 } else { 2 };
            self.space();
            let word = self.word()?;
            let quoted = ['\'', '"']
                .iter()
                .find_map(|q| word.strip_prefix(*q)?.strip_suffix(*q));
            let end = quoted.unwrap_or(word);
            ensure!(!end.is_empty() && !end.contains(['\'', '"', '\\', '$', '`', '\n']));
            self.heredocs.push(ShellHeredoc {
                end,
                quoted: quoted.is_some(),
                tabs,
                calls: usize::MAX,
            });
            return Ok(true);
        }
        self.i += match (self.peek(0), self.peek(1), self.peek(2)) {
            (b'<' | b'>', b'(', _) | (_, b'>', b'|' | b'!') | (b'>', b'!', _) => {
                bail!("redirect")
            }
            (b'&', _, b'>') => {
                ensure!(!matches!(self.peek(3), b'|' | b'!'));
                3
            }
            (b'&', ..) | (b'>', b'>' | b'|' | b'&', _) | (b'<', b'&' | b'>', _) => 2,
            _ => 1,
        };
        self.space();
        let calls = std::mem::take(&mut self.calls);
        self.word()?;
        nested.append(&mut std::mem::replace(&mut self.calls, calls));
        Ok(true)
    }

    fn word(&mut self) -> Result<&'a str> {
        let start = self.i;
        loop {
            match self.peek(0) {
                0 | b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b')' => break,
                b'\\' if self.peek(1) == b'\n' => break,
                // `{name}` or a number before a redirect belongs to it.
                b'<' | b'>' => {
                    ensure!(self.text.as_bytes()[start] != b'{');
                    break;
                }
                b'(' => bail!("function, array or pattern"),
                c => {
                    self.part(false)?;
                    // In a nested command, `#` right after a quote or expansion is a comment.
                    ensure!(self.depth == 1 || self.peek(0) != b'#' || !b"'\"$`".contains(&c));
                }
            }
        }
        ensure!(self.i > start);
        Ok(&self.text[start..self.i])
    }

    fn part(&mut self, quoted: bool) -> Result<()> {
        // A here-document would start inside the word.
        ensure!(self.peek(0) != b'\n' || quoted && self.heredocs.is_empty());
        match self.peek(0) {
            0 => bail!("unexpected end"),
            b'\\' => {
                ensure!(self.peek(1) != 0);
                self.i += 2;
            }
            b'\'' if !quoted => {
                let rest = &self.text[self.i + 1..];
                let end = rest.find('\'').ok_or_else(|| anyhow::anyhow!("quote"))?;
                ensure!(self.heredocs.is_empty() || !rest[..end].contains('\n'));
                self.i += end + 2;
            }
            b'"' => {
                self.i += 1;
                while self.peek(0) != b'"' {
                    self.part(true)?;
                }
                self.i += 1;
            }
            b'$' => self.dollar(quoted)?,
            b'`' => {
                let rest = &self.text[self.i + 1..];
                let end = rest.find('`').ok_or_else(|| anyhow::anyhow!("backquote"))?;
                // Backslashes are unescaped before the nested command is read.
                ensure!(!rest[..end].contains('\\'));
                let mut inner = Shell {
                    text: &rest[..end],
                    i: 0,
                    depth: self.depth,
                    calls: std::mem::take(&mut self.calls),
                    heredocs: Vec::new(),
                    invalid: false,
                };
                ensure!(self.heredocs.is_empty());
                let read = inner.list(&[]);
                self.invalid = inner.invalid;
                read?;
                ensure!(inner.i == end && inner.heredocs.is_empty());
                self.calls = inner.calls;
                self.i += end + 2;
            }
            _ => self.i += 1,
        }
        Ok(())
    }

    fn variable(&mut self) -> &'a str {
        let rest = &self.text[self.i..];
        let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        let found = &rest[..end.unwrap_or(rest.len())];
        self.i += found.len();
        found
    }

    fn dollar(&mut self, quoted: bool) -> Result<()> {
        self.i += 1;
        match self.peek(0) {
            b'(' if self.peek(1) == b'(' => {
                static SUM: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
                    let value = r"[ \t]*(?:[0-9]+|\$?[A-Za-z_][A-Za-z0-9_]*)[ \t]*";
                    regex::Regex::new(&format!(r"^\(\({value}(?:[-+*/%]{value})*\)\)")).unwrap()
                });
                let sum = SUM.find(&self.text[self.i..]);
                self.i += sum.ok_or_else(|| anyhow::anyhow!("arithmetic"))?.len();
            }
            b'(' => {
                self.i += 1;
                ensure!(self.heredocs.is_empty());
                self.list(&[])?;
                ensure!(self.heredocs.is_empty());
                self.token(b')')?;
            }
            b'{' => {
                self.i += 1;
                self.parameter()?;
            }
            b'[' => bail!("arithmetic"),
            b'\'' | b'"' if !quoted => bail!("quote"),
            c if c.is_ascii_alphabetic() || c == b'_' => {
                self.variable();
            }
            c if c.is_ascii_digit() || b"@*#$?!-".contains(&c) => self.i += 1,
            // A lone `$` is literal.
            _ => {}
        }
        Ok(())
    }

    fn parameter(&mut self) -> Result<()> {
        let length = self.peek(0) == b'#';
        self.i += usize::from(length);
        let variable = self.variable().as_bytes();
        ensure!(name(variable) || !variable.is_empty() && variable.iter().all(u8::is_ascii_digit));
        ensure!(!length || self.peek(0) == b'}');
        let (operator, next) = (self.peek(0), self.peek(1));
        self.i += 1;
        match operator {
            b'}' => return Ok(()),
            b':' if b"-=?+".contains(&next) => self.i += 1,
            b':' => {
                let slice = regex!(r"^[0-9]+(?::[0-9]+)?\}").find(&self.text.as_bytes()[self.i..]);
                self.i += slice.ok_or_else(|| anyhow::anyhow!("slice"))?.len();
                return Ok(());
            }
            b'-' | b'=' | b'?' | b'+' => {}
            b'#' | b'%' | b'^' | b',' => self.i += usize::from(next == operator),
            b'/' => {
                self.i += usize::from(next == b'/');
                while !matches!(self.peek(0), b'/' | b'}') {
                    self.part(false)?;
                }
                self.i += usize::from(self.peek(0) == b'/');
            }
            _ => bail!("parameter"),
        }
        while self.peek(0) != b'}' {
            self.part(false)?;
        }
        self.i += 1;
        Ok(())
    }
}

/// Whether a word starts with a valid `NAME=` or `NAME+=`; `None` without a literal `=`. Array
/// elements are errors.
fn assignment(word: &str) -> Result<Option<bool>> {
    let literal = &word[..word.find(['\'', '"', '$', '`']).unwrap_or(word.len())];
    let Some((key, _)) = literal.split_once('=') else {
        let element = literal.split_once('[');
        ensure!(!element.is_some_and(|(key, _)| name(key.as_bytes())));
        return Ok(None);
    };
    let valid = name(key.strip_suffix('+').unwrap_or(key).as_bytes());
    ensure!(valid || !literal.contains('['));
    Ok(Some(valid))
}

fn name(s: &[u8]) -> bool {
    !s.is_empty()
        && !s[0].is_ascii_digit()
        && s.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Trivy's Dockerfile detector, by file name. `None` when Go's Unicode case folding could differ.
fn detected(path: &str) -> Option<bool> {
    let base = path.rsplit('/').next()?;
    let ext = base.rfind('.').map_or("", |i| &base[i..]);
    let stem = &base[..base.len() - ext.len()];
    if !ext.is_ascii() {
        return None;
    }
    Some(
        ["Dockerfile", "Containerfile"].iter().any(|name| {
            stem == *name || ext.get(1..).is_some_and(|e| e.eq_ignore_ascii_case(name))
        }),
    )
}

/// BuildKit's Dockerfile parser and strict instruction checks, as reduced by pods.go
/// `dockerCommands`. `None` means Trivy decides.
pub(super) fn parse(path: &str, text: &str) -> Option<Vec<Value>> {
    // Trivy's inline ignore rules start with these exact prefixes (`pkg/iac/ignore`).
    if detected(path) != Some(true) || text.contains("trivy:") || text.contains("tfsec:") {
        return None;
    }
    let mut commands = Vec::new();
    for line in lines(text)? {
        commands.push(instruction(&line)?);
    }
    (!commands.is_empty()).then_some(commands)
}

/// Whether Trivy skips the file: it isn't named as a Dockerfile, or an instruction is unknown, which
/// fails BuildKit's `ParseInstruction` in Trivy's lenient parser too. `false` when unsure.
pub(super) fn rejected(path: &str, text: &str) -> bool {
    match detected(path) {
        Some(false) => true,
        None => false,
        Some(true) => lines(text).is_some_and(|lines| {
            lines.iter().any(|line| {
                let name = line
                    .text
                    .trim()
                    .split(whitespace)
                    .next()
                    .unwrap_or_default();
                ![
                    "add",
                    "arg",
                    "cmd",
                    "copy",
                    "entrypoint",
                    "env",
                    "expose",
                    "from",
                    "healthcheck",
                    "label",
                    "maintainer",
                    "onbuild",
                    "run",
                    "shell",
                    "stopsignal",
                    "user",
                    "volume",
                    "workdir",
                ]
                .contains(&name.to_ascii_lowercase().as_str())
            })
        }),
    }
}

struct Line<'a> {
    text: String,
    start: usize,
    /// The line itself when it has no continuation.
    original: Option<&'a str>,
    heredocs: Vec<Heredoc>,
}

struct Heredoc {
    name: String,
    chomp: bool,
    content: String,
}

/// BuildKit's logical lines. `None` for a custom escape and other syntax not reproduced here.
fn lines(text: &str) -> Option<Vec<Line<'_>>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // Go's scanner fails on a line that fills its 64 KiB buffer.
    if text.chars().any(|c| c.is_whitespace() && !c.is_ascii())
        || text.split('\n').any(|line| line.len() > 65_000)
    {
        return None;
    }
    let mut out = Vec::new();
    let mut lines = text.split_inclusive('\n');
    let mut number = 0;
    let mut directives = true;
    let mut seen = BTreeSet::new();
    while let Some(raw) = lines.next() {
        number += 1;
        let token = raw.trim_end_matches(['\r', '\n']).trim_start();
        if directives {
            match directive(token) {
                // A custom escape changes continuation and quoting; BuildKit rejects repeats.
                Some("escape") => return None,
                Some(key) if !seen.insert(key) => return None,
                Some(_) => continue,
                None => directives = false,
            }
        }
        if token.starts_with('#') {
            // Outside the leading directives, Trivy crashes on a comment that reads as one of these.
            if directive(token) == Some("check") {
                return None;
            }
            continue;
        }
        let start = number;
        let (first, mut end) = continuation(token);
        if end && first.is_empty() {
            continue;
        }
        // Trivy names a stage after the FROM line; only a plain single line is reproduced here.
        let original = (end && raw.trim_end_matches(['\r', '\n']) == token).then_some(token);
        let mut line = first.to_owned();
        while !end {
            let Some(raw) = lines.next() else { break };
            number += 1;
            let next = raw.trim_end_matches(['\r', '\n']);
            if next.trim_start().starts_with('#') || next.trim_start().is_empty() {
                continue;
            }
            let (part, done) = continuation(next);
            line.push_str(part);
            end = done;
        }
        let mut heredocs = Vec::new();
        if line.contains("<<") {
            let (cmd, _, args) = split(&line)?;
            match cmd.as_str() {
                "add" | "copy" | "run" if array(args)?.is_none() => {
                    for word in lex(&line)? {
                        heredocs.extend(heredoc(word)?);
                    }
                }
                "onbuild" => return None,
                _ => {}
            }
        }
        for doc in &mut heredocs {
            loop {
                let raw = lines.next()?;
                number += 1;
                let end = raw.trim_end_matches(['\r', '\n']);
                if doc.name
                    == if doc.chomp {
                        end.trim_start_matches('\t')
                    } else {
                        end
                    }
                {
                    break;
                }
                doc.content.push_str(raw);
            }
        }
        out.push(Line {
            text: line,
            start,
            original,
            heredocs,
        });
    }
    Some(out)
}

/// The words of BuildKit's `shell.Lex` with quotes and escapes kept. `None` for an open quote and
/// for the `${}` forms it rewrites.
fn lex(text: &str) -> Option<Vec<&str>> {
    let bytes = text.as_bytes();
    let blank = |c: &u8| matches!(c, b'\t'..=b'\r' | b' ');
    let variable = |i: usize| match bytes.get(i + 1) {
        Some(b'{') => regex!(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}")
            .find(&bytes[i..])
            .map(|m| m.len()),
        _ => Some(1),
    };
    let mut words = Vec::new();
    let (mut start, mut i) = (0, 0);
    while i < bytes.len() {
        i += match bytes[i] {
            c if blank(&c) => {
                if start < i {
                    words.push(&text[start..i]);
                }
                start = i + 1;
                1
            }
            b'\\' => 1 + text[i + 1..].chars().next().map_or(0, char::len_utf8),
            b'\'' => text[i + 1..].find('\'')? + 2,
            b'"' => {
                let mut end = i + 1;
                while *bytes.get(end)? != b'"' {
                    end += match (bytes[end], bytes.get(end + 1)) {
                        (b'\\', Some(b'"' | b'$' | b'\\')) => 2,
                        (b'$', _) => variable(end)?,
                        _ => 1,
                    };
                }
                end + 1 - i
            }
            b'$' => variable(i)?,
            // Blanks between the operator and its word don't split them.
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                2 + bytes[i + 2..].iter().take_while(|c| blank(c)).count()
            }
            _ => 1,
        };
    }
    if start < i {
        words.push(&text[start..]);
    }
    Some(words)
}

/// BuildKit's `ParseHeredoc`, without the content. The outer `None` leaves a partly quoted or
/// expanded name to Trivy.
fn heredoc(word: &str) -> Option<Option<Heredoc>> {
    let Some(rest) = word
        .trim_start_matches(|c: char| c.is_ascii_digit())
        .strip_prefix("<<")
    else {
        return Some(None);
    };
    let (chomp, rest) = match rest.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let rest = rest.trim_start_matches(GO_SPACE);
    if rest.is_empty() || rest.contains('<') {
        return Some(None);
    }
    if rest.contains("''") || rest.contains("\"\"") {
        return None;
    }
    if lex(rest)?.len() != 1 {
        return Some(None);
    }
    let rest = rest.trim_end();
    let name = ['\'', '"']
        .iter()
        .find_map(|q| rest.strip_prefix(*q)?.strip_suffix(*q))
        .unwrap_or(rest);
    (!name.contains(['\'', '"', '\\', '$'])).then(|| {
        Some(Heredoc {
            name: name.to_owned(),
            chomp,
            content: String::new(),
        })
    })
}

/// Trivy's `processHeredoc`: the shell text of an instruction with here-documents.
fn script(first: &str, heredocs: &[Heredoc]) -> Option<String> {
    let doc = heredocs.first()?;
    if heredoc(first)?.is_none() || doc.content.starts_with("#!") {
        let mut text = first.to_owned();
        for doc in heredocs {
            text.extend(["\n", &doc.content, &doc.name]);
        }
        return Some(text);
    }
    let content = doc.content.replace("\r\n", "\n");
    let lines = content.strip_suffix('\n').unwrap_or(&content).split('\n');
    let lines: Vec<_> = lines
        .map(|l| {
            if doc.chomp {
                l.trim_start_matches('\t')
            } else {
                l
            }
        })
        .collect();
    Some(lines.join(" ; "))
}

fn directive(token: &str) -> Option<&'static str> {
    let rest = token.strip_prefix('#')?.trim_start();
    let (key, value) = rest.split_once('=')?;
    let key = key.trim_end();
    if !key.starts_with(|c: char| c.is_ascii_alphabetic())
        || !key.chars().all(|c| c.is_ascii_alphanumeric())
        || value.trim().is_empty()
    {
        return None;
    }
    ["syntax", "check", "escape"]
        .into_iter()
        .find(|k| key.eq_ignore_ascii_case(k))
}

fn continuation(line: &str) -> (&str, bool) {
    let trimmed = line.trim_end_matches([' ', '\t']);
    match trimmed.strip_suffix('\\') {
        Some("") => ("", false),
        Some(body) if !body.ends_with('\\') => (body, false),
        _ => (line, true),
    }
}

fn whitespace(c: char) -> bool {
    matches!(c, '\t' | '\x0b' | '\x0c' | '\r' | ' ')
}

/// BuildKit's `splitCommand`: the lowercase instruction, its flags without quotes or escapes, and
/// the rest.
fn split(line: &str) -> Option<(String, Vec<String>, &str)> {
    let line = line.trim();
    let (name, rest) = match line.find(whitespace) {
        Some(i) => (&line[..i], line[i..].trim_start_matches(whitespace)),
        None => (line, ""),
    };
    let mut flags = Vec::new();
    let mut args = rest.trim_start();
    while args.starts_with("--") {
        let mut word = String::new();
        let mut quote = None;
        let mut end = args.len();
        let mut chars = args.char_indices();
        while let Some((i, c)) = chars.next() {
            match quote {
                None if c.is_whitespace() => {
                    end = i;
                    break;
                }
                None if matches!(c, '\'' | '"') => quote = Some(c),
                Some(q) if c == q => quote = None,
                _ if c == '\\' => word.extend(chars.next().map(|(_, c)| c)),
                _ => word.push(c),
            }
        }
        // BuildKit reads flags byte by byte.
        if !args[..end].is_ascii() {
            return None;
        }
        args = args[end..].trim_start();
        if word == "--" {
            break;
        }
        flags.push(word);
    }
    Some((name.to_ascii_lowercase(), flags, args.trim()))
}

fn instruction(line: &Line) -> Option<Value> {
    let (cmd, flags, args) = split(&line.text)?;
    let mut json = false;
    let mut values: Vec<String> = match cmd.as_str() {
        "from" | "expose" => fields(args),
        "user" | "workdir" | "maintainer" | "stopsignal" => (!args.is_empty())
            .then(|| args.to_owned())
            .into_iter()
            .collect(),
        "run" | "cmd" | "entrypoint" | "shell" => match array(args)? {
            Some(list) => {
                json = true;
                list
            }
            None => (!args.is_empty())
                .then(|| args.to_owned())
                .into_iter()
                .collect(),
        },
        "copy" | "add" | "volume" => match array(args)? {
            Some(list) => list,
            None => fields(args),
        },
        "arg" => words(args),
        "env" | "label" => pairs(args)?,
        "healthcheck" => {
            let typ = args.split(char::is_whitespace).next().unwrap_or_default();
            if typ.is_empty() {
                Vec::new()
            } else {
                let rest = args[typ.len()..].trim_start();
                let mut values = vec![typ.to_owned()];
                match array(rest)? {
                    Some(list) => {
                        json = true;
                        values.extend(list);
                    }
                    None if !rest.is_empty() => values.push(rest.to_owned()),
                    None => {}
                }
                values
            }
        }
        _ => return None,
    };
    // instructions.ParseInstruction
    let valid = flags_valid(&cmd, &flags)
        && match cmd.as_str() {
            "from" => match values.as_slice() {
                [_] => true,
                [_, keyword, name] => {
                    let name = name.to_ascii_lowercase();
                    keyword.eq_ignore_ascii_case("as")
                        && name.starts_with(|c: char| c.is_ascii_lowercase())
                        && name.chars().all(|c| {
                            c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c)
                        })
                }
                _ => false,
            },
            "user" | "workdir" | "maintainer" | "stopsignal" => values.len() == 1,
            "copy" | "add" => values.len() >= 2 && heredoc(values.last()?)?.is_none(),
            "expose" => !values.is_empty(),
            "volume" => !values.is_empty() && values.iter().all(|v| !v.trim().is_empty()),
            "env" | "label" => !values.is_empty() && values.chunks(3).all(|kv| !kv[0].is_empty()),
            "arg" => !values.is_empty() && values.iter().all(|v| !v.starts_with('=')),
            "shell" => json && !values.is_empty(),
            "healthcheck" => match values.first().map(|t| t.to_ascii_uppercase()).as_deref() {
                // BuildKit ignores flags on NONE without parsing them.
                Some("NONE") => values.len() == 1 && flags.is_empty(),
                Some("CMD") => !json || values.len() > 1,
                _ => false,
            },
            _ => true,
        };
    if !valid {
        return None;
    }
    if !line.heredocs.is_empty() {
        values = vec![script(values.first()?, &line.heredocs)?];
    }
    let mut name = None;
    match cmd.as_str() {
        // Only the names matter, and the values may be secrets.
        "env" if !values.len().is_multiple_of(3) => return None,
        "env" => values = values.into_iter().step_by(3).collect(),
        "from" => {
            // Trivy names the stage after the original line, flags included.
            let original = line.original?;
            let named = original.strip_prefix("FROM ").unwrap_or(original).trim();
            name = Some(named.to_owned());
        }
        "arg" | "user" | "workdir" | "expose" | "copy" | "add" | "run" => {}
        _ => values.clear(),
    }
    let mut out =
        serde_json::json!({"cmd": cmd, "args": values, "flags": flags, "line": line.start});
    if let Some(name) = name {
        out["name"] = name.into();
    }
    Some(out)
}

/// BuildKit's strict `BFlags.Parse` and the parse-time RUN hooks. HEALTHCHECK durations, devices
/// and unknown flags are left to Trivy.
fn flags_valid(cmd: &str, flags: &[String]) -> bool {
    #[derive(PartialEq)]
    enum Kind {
        Bool,
        Str,
        Strs,
    }
    use Kind::*;
    let allowed: &[(&str, Kind)] = match cmd {
        "copy" => &[
            ("chown", Str),
            ("from", Str),
            ("chmod", Str),
            ("link", Bool),
            ("exclude", Strs),
            ("parents", Bool),
        ],
        "add" => &[
            ("chown", Str),
            ("chmod", Str),
            ("link", Bool),
            ("keep-git-dir", Bool),
            ("checksum", Str),
            ("unpack", Bool),
            ("exclude", Strs),
        ],
        "from" => &[("platform", Str)],
        "run" => &[("mount", Strs), ("network", Str), ("security", Str)],
        "healthcheck" => &[
            ("interval", Str),
            ("timeout", Str),
            ("start-period", Str),
            ("start-interval", Str),
            ("retries", Str),
        ],
        _ => &[],
    };
    let mut used = BTreeSet::new();
    flags.iter().all(|flag| {
        let (name, value) = match flag[2..].split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (&flag[2..], None),
        };
        let Some((_, kind)) = allowed.iter().find(|(n, _)| *n == name) else {
            return false;
        };
        if !used.insert(name) && *kind != Strs {
            return false;
        }
        match (kind, value) {
            (Bool, None) => true,
            (Bool, Some(v)) => ["true", "false"].contains(&v.to_ascii_lowercase().as_str()),
            (_, None) => false,
            (_, Some(v)) => match name {
                "network" => ["default", "none", "host"].contains(&v),
                "security" => ["sandbox", "insecure"].contains(&v),
                "retries" => v.is_empty() || v.len() <= 9 && v.bytes().all(|b| b.is_ascii_digit()),
                "interval" | "timeout" | "start-period" | "start-interval" => interval(v),
                // Without an expander, parseMount checks only the CSV syntax and `from`.
                "mount" => {
                    !v.is_empty()
                        && !v.contains('"')
                        && v.split(',').all(|field| match field.split_once('=') {
                            Some((key, value)) if key.eq_ignore_ascii_case("from") => {
                                value.find('$').is_none_or(|i| i == value.len() - 1)
                            }
                            _ => true,
                        })
                }
                _ => true,
            },
        }
    })
}

/// Whether BuildKit's `parseOptInterval` accepts the value: empty, zero or at least 1ms per Go's
/// `time.ParseDuration`. Only unsigned `ns`, `us`, `ms`, `s`, `m` and `h` terms are reproduced;
/// Go rounds fractions through a float, so a fractional value needs a margin above 1ms.
fn interval(value: &str) -> bool {
    if value.is_empty() || value == "0" {
        return true;
    }
    let (mut total, mut fraction, mut rest) = (0u128, false, value);
    while !rest.is_empty() {
        let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
        let whole = digits(rest);
        let (int, after) = rest.split_at(whole);
        let (frac, after) = match after.strip_prefix('.') {
            Some(after) => after.split_at(digits(after)),
            None => ("", after),
        };
        if int.is_empty() || int.len() > 18 || frac.len() > 18 {
            return false;
        }
        let unit_len = after.bytes().take_while(u8::is_ascii_alphabetic).count();
        let unit: u128 = match &after[..unit_len] {
            "ns" => 1,
            "us" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return false,
        };
        let scale = 10u128.pow(frac.len() as u32);
        total +=
            int.parse::<u128>().unwrap() * unit + frac.parse::<u128>().unwrap_or(0) * unit / scale;
        fraction |= frac.bytes().any(|b| b != b'0');
        rest = &after[unit_len..];
        if total > 1 << 62 {
            return false;
        }
    }
    let zero = !value.bytes().any(|b| (b'1'..=b'9').contains(&b));
    zero || total >= if fraction { 2_000_000 } else { 1_000_000 }
}

fn fields(args: &str) -> Vec<String> {
    args.split(whitespace)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

// Some(None): not a JSON array, so BuildKit keeps the text. None: an array of non-strings.
fn array(args: &str) -> Option<Option<Vec<String>>> {
    let args = args.trim_start();
    if !args.starts_with('[') {
        return Some(None);
    }
    let Ok(list) = serde_json::from_str::<Vec<Value>>(args) else {
        return Some(None);
    };
    list.into_iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect::<Option<_>>()
        .map(Some)
}

// BuildKit parseWords: quotes and escapes stay in the word.
fn words(rest: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut blank = false;
    let mut quote = None;
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            None if c.is_whitespace() => {
                if blank || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                blank = false;
                continue;
            }
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                    blank = true;
                }
                if c == '\\' {
                    if let Some(next) = chars.next() {
                        word.push(c);
                        word.push(next);
                    }
                    continue;
                }
                word.push(c);
            }
            Some(q) => {
                if c == q {
                    quote = None;
                }
                if c == '\\' && q != '\'' {
                    match chars.next() {
                        Some(next) => {
                            word.push(c);
                            word.push(next);
                        }
                        None => quote = None,
                    }
                    continue;
                }
                word.push(c);
            }
        }
    }
    if blank || !word.is_empty() {
        words.push(word);
    }
    words
}

// BuildKit parseNameVal: `KEY name value` or `KEY a=b c=d`, as key, value, separator triples.
fn pairs(rest: &str) -> Option<Vec<String>> {
    let list = words(rest);
    let Some(first) = list.first() else {
        return Some(Vec::new());
    };
    if !first.contains('=') {
        let i = rest.find(whitespace)?;
        let value = rest[i..].trim_start_matches(whitespace);
        return Some(vec![rest[..i].to_owned(), value.to_owned(), String::new()]);
    }
    let mut out = Vec::new();
    for word in list {
        let (key, value) = word.split_once('=')?;
        out.extend([key.to_owned(), value.to_owned(), "=".to_owned()]);
    }
    Some(out)
}

#[test]
#[ignore = "needs a corpus and Go decoder output in PAIKATA_DOCKERFILE_ORACLE"]
fn parser_matches_go_decoder() {
    let root = std::path::PathBuf::from(std::env::var("PAIKATA_DOCKERFILE_CORPUS").unwrap());
    let oracle: serde_json::Map<String, Value> = serde_json::from_slice(
        &std::fs::read(std::env::var("PAIKATA_DOCKERFILE_ORACLE").unwrap()).unwrap(),
    )
    .unwrap();
    let normalize = |v: &Value| {
        let mut v = v.clone();
        for c in v.as_array_mut().into_iter().flatten() {
            for key in ["args", "flags"] {
                if c[key].is_null() {
                    c[key] = serde_json::json!([]);
                }
            }
        }
        v
    };
    let mut counts = BTreeMap::<&str, usize>::new();
    for (path, go) in &oracle {
        let text = std::fs::read_to_string(root.join(path)).unwrap_or_default();
        let rust = parse(path, &text).map(Value::from);
        let kind = match (&rust, go.is_null()) {
            (None, true) => "both-none",
            (None, false) => "rust-none",
            (Some(_), true) => "go-none",
            (Some(r), false) if normalize(r) == normalize(go) => "same",
            _ => "differ",
        };
        *counts.entry(kind).or_default() += 1;
        if matches!(kind, "go-none" | "differ")
            || std::env::var_os("SHOW_ALL").is_some() && kind == "rust-none"
        {
            println!("{kind} {path}");
        }
    }
    println!("{counts:?}");
    assert!(!counts.contains_key("go-none") && !counts.contains_key("differ"));
}

#[test]
fn dockerfile_lines_flags_and_fallback() {
    let source = "# syntax=docker/dockerfile:1\n# check=skip=all\nARG BASE=debian:12 OTHER\nFROM ${BASE} AS build\nRUN apt-get update \\\n# inline comment\n\n    && apt-get install -y curl\nENV PATH /usr/local/bin:$PATH\nCOPY --from=build [\"/a\", \"/b\"]\nHEALTHCHECK CMD curl -f http://localhost/\nUSER app:app\n";
    let commands = parse("app/Dockerfile.dev", source).unwrap();
    let get = |i: usize, key: &str| commands[i][key].clone();
    assert_eq!(
        get(0, "args"),
        serde_json::json!(["BASE=debian:12", "OTHER"])
    );
    assert_eq!(
        get(1, "args"),
        serde_json::json!(["${BASE}", "AS", "build"])
    );
    assert_eq!(get(1, "name"), "${BASE} AS build");
    assert_eq!(
        get(2, "args"),
        serde_json::json!(["apt-get update     && apt-get install -y curl"])
    );
    assert_eq!((get(2, "line"), get(3, "line")), (5.into(), 9.into()));
    assert_eq!(get(3, "args"), serde_json::json!(["PATH"]));
    assert_eq!(get(4, "flags"), serde_json::json!(["--from=build"]));
    assert_eq!(get(4, "args"), serde_json::json!(["/a", "/b"]));
    assert_eq!(get(5, "args"), serde_json::json!([]));
    for (name, text) in [
        ("Dockerfile.prod.dev", source),
        ("dockerfile", source),
        ("Dockerfile", "# escape=`\nFROM scratch\n"),
        ("Dockerfile", "# syntax=a\n# syntax=b\nFROM scratch\n"),
        ("Dockerfile", "FROM scratch\n# check=skip=all\nRUN id\n"),
        ("Dockerfile", "FROM scratch\nRUN <<EOF\nid\n"),
        ("Dockerfile", "FROM scratch\nRUN <<$EOF\nid\n$EOF\n"),
        ("Dockerfile", "FROM scratch\nCOPY a <<EOF\nid\nEOF\n"),
        ("Dockerfile", "FROM scratch\nONBUILD RUN <<EOF\nid\nEOF\n"),
        ("Dockerfile", "FROM scratch # trivy:ignore:DS002\n"),
        ("Dockerfile", "#tfsec:ignore:DS002\nFROM scratch\n"),
        ("Dockerfile", "FROM scratch AS Build!\n"),
        ("Dockerfile", "FROM a b\n"),
        ("Dockerfile", "FROM scratch\nSHELL /bin/sh -c\n"),
        ("Dockerfile", "FROM scratch\nRUN [\"a\", 1]\n"),
        ("Dockerfile", "FROM scratch \\\n  AS base\n"),
        ("Dockerfile", "FROM scratch\nCOPY one\n"),
        ("Dockerfile", "FROM scratch\nONBUILD RUN id\n"),
        ("Dockerfile", "FROM scratch\nFOO bar\n"),
        ("Dockerfile", "# only a comment\n"),
    ] {
        assert!(parse(name, text).is_none(), "{name}: {text}");
    }
    for text in [
        "# do not IGNORE this\nFROM scratch\n",
        "# Trivy:ignore:DS002\nFROM scratch\n",
    ] {
        assert!(parse("Dockerfile", text).is_some(), "{text}");
    }
    let env = parse("Dockerfile", "FROM scratch\nENV A=1 B=\"2 3\"\nARG A=b=c\n").unwrap();
    assert_eq!(env[1]["args"], serde_json::json!(["A", "B"]));
    assert_eq!(env[2]["args"], serde_json::json!(["A=b=c"]));
    for (line, name) in [
        ("FROM $IMAGE ", "$IMAGE"),
        ("FROM  a   AS  b", "a   AS  b"),
        ("from a as b", "from a as b"),
        (
            "FROM --platform=linux/amd64\ta",
            "--platform=linux/amd64\ta",
        ),
    ] {
        let from = parse("Dockerfile", &format!("ARG IMAGE\n{line}\n")).unwrap();
        assert_eq!(from[1]["name"], name);
    }
    let shell = parse(
        "Containerfile",
        "FROM scratch\nRUN [\"sh\", \"-c\", \"id\"]\nCMD id\nRUN not [json\n",
    )
    .unwrap();
    assert_eq!(shell[1]["args"], serde_json::json!(["sh", "-c", "id"]));
    assert_eq!(shell[2]["args"], serde_json::json!([]));
    assert_eq!(shell[3]["args"], serde_json::json!(["not [json"]));
}

#[test]
fn buildkit_flags_and_rejected_files() {
    let ok = |text: &str| parse("Dockerfile", text).is_some();
    assert!(ok(
        "FROM --platform=linux/amd64 alpine AS a\nCOPY --from=a --link --chown=1 --exclude=x --exclude=y a b\n"
    ));
    assert!(ok(
        "FROM alpine\nRUN --mount=type=cache,target=/x --network=none id\nADD --checksum=sha256:0 --unpack=false a b\n"
    ));
    assert!(!ok("FROM alpine\nRUN --mount=from=$X,target=/x id\n"));
    assert!(ok("FROM alpine\nRUN --mount=\"type=bind\" id\n"));
    assert!(!ok("FROM alpine\nRUN --mount=\\\"type=bind id\n"));
    assert!(!ok("FROM alpine\nRUN --network=bridge id\n"));
    assert!(!ok("FROM alpine\nCOPY --link=maybe a b\n"));
    assert!(!ok("FROM alpine\nCOPY --chown=1 --chown=2 a b\n"));
    assert!(!ok("FROM alpine\nUSER --x=1 app\n"));
    assert!(!ok(
        "FROM alpine\nHEALTHCHECK --interval=5s --mount=x CMD true\n"
    ));
    let stage = parse("Dockerfile", "FROM --platform=x alpine AS a\n").unwrap();
    assert_eq!(stage[0]["name"], "--platform=x alpine AS a");
    assert!(rejected("Dockerfile", "{{ include \"x\" }}\nFROM alpine\n"));
    assert!(rejected("a/Dockerfile", "FROM a\nCROSS_BUILD_COPY a b\n"));
    assert!(rejected("Dockerfile_test.go", "package main\n"));
    assert!(!rejected("Dockerfile", "FROM alpine\nRUN a \\\n  b\n"));
    assert!(!rejected(
        "Dockerfile",
        "FROM alpine\nRUN <<EOF\nCROSS id\nEOF\n"
    ));
    assert!(rejected(
        "Dockerfile",
        "FROM alpine\nRUN <<EOF\nid\nEOF\nCROSS id\n"
    ));
    assert!(!rejected("a.Do\u{212a}kerfile", "{{\n"));
}

#[test]
fn healthcheck_flags_follow_buildkit() {
    for (value, ok) in [
        ("", true),
        ("0", true),
        ("0s", true),
        ("0.0s", true),
        ("1ms", true),
        ("1m30s", true),
        ("1.5s", true),
        ("1.s", true),
        ("999us", false),
        ("1.5ms", false),
        ("0.0000001s", false),
        ("00", false),
        ("1", false),
        ("-1s", false),
        ("+1s", false),
        (".5s", false),
        ("1µs", false),
        ("1d", false),
        ("99999999999999999999h", false),
    ] {
        assert_eq!(interval(value), ok, "{value}");
    }
    let parsed = |line: &str| parse("Dockerfile", &format!("FROM a\n{line}\n")).is_some();
    assert!(parsed(
        "HEALTHCHECK --interval=1m --timeout=3s --start-period=0 --start-interval=5s --retries=3 CMD true"
    ));
    assert!(parsed("HEALTHCHECK --retries= CMD true"));
    assert!(!parsed("HEALTHCHECK --retries=-1 CMD true"));
    assert!(!parsed("HEALTHCHECK --retries=9999999999 CMD true"));
    assert!(!parsed("HEALTHCHECK --interval CMD true"));
    assert!(!parsed("HEALTHCHECK --interval=1s --interval=2s CMD true"));
    assert!(!parsed("HEALTHCHECK --unknown=1 CMD true"));
    assert!(!parsed("HEALTHCHECK --interval=1s NONE"));
    assert!(parsed("HEALTHCHECK NONE"));
}

#[test]
fn shell_calls_follow_trivy() {
    let calls = |text: &str| {
        shell(text).map(|calls| {
            let calls = calls.expect("a valid script");
            let calls: Vec<_> = calls.iter().map(|words| words.join(" ")).collect();
            calls.join(" ; ")
        })
    };
    for (text, want) in [
        (
            "A=$(b $(c)) d \"$(e)\" > $(f) `g`",
            "d \"$(e)\" `g` ; b $(c) ; c ; e ; g ; f",
        ),
        (
            "if ! a; then b; elif c; then d; else e; fi && f",
            "a ; b ; c ; d ; e ; f",
        ),
        ("for x in $(a) b; do c $x; done | d", "a ; c $x ; d"),
        ("while a; do b; done; until c; do d; done", "a ; b ; c ; d"),
        ("case $x in a|b) c ;; (*) d; esac", "c ; d"),
        ("(a; { b; }) 2>&1 | c &>/dev/null", "a ; b ; c"),
        (
            "export A=$(b) && find . -exec rm {} \\;",
            "b ; find . -exec rm {} \\;",
        ),
        ("[ ! -f a ] || b # c; d", "[ ! -f a ] ; b"),
        (
            "a ${b:-$(c)} ${d%.*} ${e//./_} $((f + 1)) g$",
            "a ${b:-$(c)} ${d%.*} ${e//./_} $((f + 1)) g$ ; c",
        ),
        ("A=1", ""),
        (">a", ""),
        ("sed s#\"$a\"#b#", "sed s#\"$a\"#b#"),
        (">$(a) b", "b ; a"),
        (
            "set -e\n\nif a; then # c\n  b\nelse\n  c \\\n    d\nfi\nf",
            "set -e ; a ; b ; c d ; f",
        ),
        (
            "cat <<A <<-'B' | a\n$x ${y}\nA\n$(no)\n\tB\nb \"1\n2\"",
            "cat ; a ; b \"1\n2\"",
        ),
        (
            "x && a <<A <<B\n$(b \"$(c)\") \\\n  \\$(no) `d`\n# it's\nA\n${e:-$(f)}\nB\ng",
            "x ; a ; b \"$(c)\" ; c ; d ; f ; g",
        ),
    ] {
        assert_eq!(calls(text).unwrap(), want, "{text}");
    }
    for text in [
        "a &&",
        "a ;; b",
        "(a",
        "$(a",
        "a)",
        "if a; fi",
        "for x in a; b",
        "then",
        "a() { b; }",
        "a=(b)",
        "[[ a ]]",
        "a <(b)",
        "a <<b",
        "a <<b | d\n$(c)\nb",
        "a <<b >$(d)\n$(c)\nb",
        "a <<b\n$cb\n$(c)b\nb",
        "a <<b\n \\\nb",
        "a <<b 'c\nd'\nb",
        "a <<<b",
        "a\\\nb",
        "a \\\\\\\n b",
        "!(a)",
        "a @(b|c)",
        "{ a; } b",
        "a[1]=b",
        ">a if b; then c; fi",
        ">a (b)",
        "$(a \"b\"#c)",
        ">a export b",
        "\"a",
        "`a \\`b\\``",
        "\u{e9}",
    ] {
        assert!(shell(text).is_err(), "{text}");
    }
    for text in [
        "a ; ; b",
        "; a",
        "if a ; then ; b ; fi",
        "a && ; b",
        "$(a ; ; b)",
    ] {
        assert!(shell(text).unwrap().is_none(), "{text}");
    }
    assert!(shell(&"(".repeat(100_000)).is_err());
}

#[test]
fn heredocs_follow_trivy() {
    let value = |text: &str| {
        let commands = parse("Dockerfile", &format!("\u{feff}FROM a\n{text}\nUSER b\n")).unwrap();
        assert_eq!(commands.len(), 3, "{text}");
        assert_eq!(commands[2]["line"], text.lines().count() + 2);
        commands[1]["args"].clone()
    };
    for (text, want) in [
        ("RUN <<EOF\na\n\n  b\nEOF", "a ;  ;   b"),
        ("RUN <<-'E F'\n\ta\n\tE F", "a"),
        ("RUN <<EOF\nEOF", ""),
        ("RUN 3<< EOF\na\nEOF", "a"),
        ("RUN <<EOF\n#!/bin/sh\na\nEOF", "<<EOF\n#!/bin/sh\na\nEOF"),
        (
            "RUN --network=none cat <<A <<B >\"$c\"\n1\nA\n2\nB",
            "cat <<A <<B >\"$c\"\n1\nA\n2\nB",
        ),
        ("COPY <<EOF /a\nb\nEOF", "b"),
        ("COPY a <<EOF /b\nc\nEOF", "a\nc\nEOF"),
    ] {
        assert_eq!(value(text), serde_json::json!([want]), "{text}");
    }
    // None of these is a heredoc for BuildKit.
    for text in [
        "RUN cat <<<x",
        "RUN [\"a\", \"<<EOF\"]",
        "RUN echo \"<<EOF\"",
        "RUN a<<EOF",
    ] {
        value(text);
    }
    let flags = parse(
        "Dockerfile",
        "FROM a\nCOPY --chown=\"$UID:0\" --from='b' c d\n",
    )
    .unwrap();
    assert_eq!(
        flags[1]["flags"],
        serde_json::json!(["--chown=$UID:0", "--from=b"])
    );
}
