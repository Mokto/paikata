use super::{Hit, Value, list, required};
use anyhow::{Result, bail, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn requires_trivy(root: &std::path::Path, path: &str) -> Result<bool> {
    let root = root.canonicalize()?;
    let file = root.join(path);
    ensure!(file.canonicalize()? == file);
    let data = crate::evidence(&file, 1 << 20)?;
    let source = std::str::from_utf8(&data)?;
    Ok(source.contains("<<")
        || source.lines().any(|line| {
            let mut words = line.split_ascii_whitespace();
            words.next().is_some_and(|s| s.eq_ignore_ascii_case("from"))
                && words.next().is_some_and(|base| base.contains('$'))
        }))
}

pub(super) fn checks(commands: &[Value]) -> Result<Vec<Hit>> {
    let mut hits = Vec::new();
    let mut aliases = BTreeMap::new();
    let mut bases = Vec::new();
    let mut stage = "";
    let mut counts = BTreeMap::new();
    let mut wget = BTreeSet::new();
    let mut curl = false;
    let mut last_user = None;
    let mut health = false;
    ensure!(commands[0]["cmd"] == "from");
    let last_stage = commands.iter().rposition(|c| c["cmd"] == "from").unwrap();
    for (index, cmd) in commands.iter().enumerate() {
        let line = cmd["line"].as_u64();
        ensure!(line.is_some());
        let mut flag = |id| hits.push((id, String::new(), line));
        let args = list(cmd, "args")?
            .iter()
            .map(|a| a.as_str().ok_or_else(|| anyhow::anyhow!("argument")))
            .collect::<Result<Vec<_>>>()?;
        let flags = list(cmd, "flags")?;
        let op = required(cmd, "cmd")?;
        ensure!(flags.is_empty() || (op == "copy" && flags.len() == 1));
        match (op, args.as_slice()) {
            ("from", [base, rest @ ..]) => {
                ensure!(!base.contains('$'));
                if curl {
                    hits.extend(wget.iter().map(|&line| (14, String::new(), line)));
                }
                wget.clear();
                curl = false;
                counts.clear();
                bases.push((*base, line));
                stage = match rest {
                    [] => "",
                    [keyword, alias]
                        if keyword.eq_ignore_ascii_case("as")
                            && alias.to_ascii_lowercase() == *alias =>
                    {
                        if let Some((previous, start)) = aliases.insert(*alias, (*base, line)) {
                            ensure!(!previous.eq_ignore_ascii_case(base));
                            hits.push((12, String::new(), start));
                        }
                        alias
                    }
                    _ => bail!("stage"),
                };
            }
            ("user", [name]) => {
                let (uid, group) = name.split_once(':').unwrap_or((name, "-"));
                last_user = Some((matches!(uid, "root" | "0") && !group.is_empty(), line));
            }
            ("cmd" | "entrypoint" | "healthcheck", _) => {
                health |= op == "healthcheck";
                let n = counts.entry(op).or_insert(0);
                *n += 1;
                if *n == 2 {
                    flag(match op {
                        "cmd" => 16,
                        "entrypoint" => 7,
                        _ => 23,
                    });
                }
            }
            ("maintainer", _) => flag(22),
            ("expose", ports) => {
                let mut high = 0;
                for port in ports {
                    let number = port.split('/').next().unwrap();
                    ensure!(number.bytes().all(|c| c.is_ascii_digit()));
                    if number.parse::<u32>()? > 65535 {
                        high += 1;
                    }
                }
                ensure!(high <= 1);
                if high == 1 {
                    flag(8);
                }
                if ports
                    .iter()
                    .any(|p| matches!(*p, "22" | "22/tcp" | "22/udp"))
                {
                    flag(4);
                }
            }
            ("workdir", [dir]) => {
                ensure!(
                    dir.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"/._-+".contains(&c))
                );
                if !dir.starts_with('/') {
                    flag(9);
                }
                if ["/proc/", "/dev/", "/boot/", "/initrd/", "/lost+found/"]
                    .iter()
                    .any(|d| dir.starts_with(d))
                {
                    flag(30);
                }
            }
            ("copy" | "add", [first, .., dest]) => {
                ensure!(
                    !["file:", "multi:", "dir:"]
                        .iter()
                        .any(|p| first.starts_with(p))
                );
                ensure!(!args.iter().any(|a| a.starts_with("--")));
                if op == "add" {
                    if !args.iter().any(|s| {
                        [".tar", "http://", "https://", "git@"]
                            .iter()
                            .any(|p| s.contains(p))
                    }) {
                        flag(5);
                    }
                } else {
                    ensure!(!dest.contains('$') && (!dest.contains('_') || dest.contains('/')));
                    for f in flags {
                        let from = f
                            .as_str()
                            .and_then(|s| s.strip_prefix("--from="))
                            .ok_or_else(|| anyhow::anyhow!("copy flag"))?;
                        if from.eq_ignore_ascii_case(stage) {
                            flag(6);
                        }
                    }
                    if args.len() > 2 && !dest.ends_with('/') {
                        flag(11);
                    }
                }
            }
            ("arg" | "env", [key]) => {
                ensure!(index >= last_stage);
                ensure!(!key.ends_with("_PATH"));
                let key = key.to_ascii_lowercase();
                if !key.split('_').any(|s| s == "public")
                    && key
                        .split('_')
                        .any(|s| matches!(s, "secret" | "password" | "token"))
                {
                    flag(31);
                } else {
                    ensure!(matches!(
                        key.as_str(),
                        "path" | "port" | "version" | "node_env" | "app_version"
                    ));
                }
            }
            ("run", [shell]) => {
                run(shell, &mut flag)?;
                for part in shell.split(" && ") {
                    if part.starts_with("wget") {
                        wget.insert(line);
                    }
                    curl |= part.starts_with("curl");
                }
            }
            ("label" | "volume" | "stopsignal" | "shell", _) => (),
            _ => bail!("unsupported instruction"),
        }
    }
    for (base, line) in bases {
        let (image, tag) = base
            .rsplit_once(':')
            .filter(|(_, tag)| !tag.contains('/'))
            .unwrap_or((base, "latest"));
        if tag == "latest" && !matches!(image, "" | "scratch") && !aliases.contains_key(image) {
            hits.push((1, String::new(), line));
        }
    }
    if curl {
        hits.extend(wget.into_iter().map(|line| (14, String::new(), line)));
    }
    if let (true, line) = last_user.unwrap_or((true, None)) {
        hits.push((2, String::new(), line));
    }
    if !health {
        hits.push((26, String::new(), None));
    }
    Ok(hits)
}

fn run(shell: &str, mut flag: impl FnMut(u16)) -> Result<()> {
    let parts: Vec<_> = shell.split(" && ").collect();
    ensure!(
        !shell.contains("  ")
            && parts.iter().all(|s| !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b" /._-:".contains(&c)))
    );
    let mut ids = BTreeSet::new();
    for (index, part) in parts.iter().enumerate() {
        let words: Vec<_> = part.split(' ').collect();
        let next = parts.get(index + 1).copied().unwrap_or_default();
        let mut check = |id, fail| {
            if fail {
                ids.insert(id);
            }
        };
        let (tool, args) = words.split_first().unwrap();
        let package_tool = |s: &str| {
            ["apt", "apt-get", "apk", "yum", "dnf", "zypper"]
                .iter()
                .any(|p| s.ends_with(p))
        };
        ensure!(!args.iter().any(|a| package_tool(a)));
        ensure!(
            !["aws ", "gcloud ", "az ", "doctl "]
                .iter()
                .any(|s| part.contains(s))
        );
        if *tool != "apt-get" || args != ["update"] {
            ensure!(!args.iter().any(|s| matches!(*s, "update" | "up")));
        }
        match *tool {
            "apt-get" if args == ["update"] => {
                ensure!(index == 0 && (parts.len() == 1 || next.starts_with("apt-get install ")));
                check(17, parts.len() == 1);
            }
            "apt-get" if args.first() == Some(&"install") => {
                ensure!(
                    index + 1 == parts.len()
                        && (index == 0 || parts[index - 1] == "apt-get update")
                );
                let (flags, names) =
                    args[1..].split_at(args[1..].iter().take_while(|s| s.starts_with('-')).count());
                ensure!(
                    !names.is_empty()
                        && names.iter().all(|s| !s.starts_with('-'))
                        && flags.iter().all(|s| matches!(
                            *s,
                            "-y" | "--yes" | "--assume-yes" | "--no-install-recommends"
                        ))
                );
                check(
                    21,
                    !flags
                        .iter()
                        .any(|s| matches!(*s, "-y" | "--yes" | "--assume-yes")),
                );
                check(29, !flags.contains(&"--no-install-recommends"));
            }
            "apk" => {
                ensure!(args.starts_with(&["add"]) || args.starts_with(&["--no-cache", "add"]));
                ensure!(
                    args.iter()
                        .all(|s| !s.starts_with('-') || *s == "--no-cache")
                );
                check(25, !args.contains(&"--no-cache"));
            }
            "yum" | "dnf" | "microdnf" | "zypper" => {
                ensure!(index == 0 && args.first() == Some(&"install"));
                let (id, clean) = match *tool {
                    "yum" => (15, "yum clean all"),
                    "dnf" => (19, "dnf clean all"),
                    "microdnf" => (27, "microdnf clean all"),
                    _ => (20, "zypper clean"),
                };
                ensure!(parts.len() == 1 || (parts.len() == 2 && next == clean));
                check(id, next != clean);
                // Trivy 0.77 also matches the dnf suffix in microdnf.
                check(19, id == 27 && next != clean);
                break;
            }
            _ => {
                ensure!(!package_tool(tool));
                ensure!(
                    !part.contains("install ")
                        || !(tool.starts_with("wget") || tool.starts_with("curl"))
                );
                check(10, tool.starts_with("sudo"));
                check(13, *tool == "cd" && !args.is_empty());
            }
        }
    }
    for id in ids {
        flag(id);
    }
    Ok(())
}
