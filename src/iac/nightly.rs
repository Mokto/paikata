use super::{Plan, plan, pods};
use anyhow::{Result, ensure};
use std::{collections::BTreeMap, env, fmt::Write, fs, path::PathBuf};

#[test]
#[ignore = "requires a public kubernetes/examples checkout and the pinned paikata-trivy helper"]
fn kubernetes_fallbacks() -> Result<()> {
    let root = PathBuf::from(env::var("KUBE_EXAMPLES")?);
    let revision = env::var("EXAMPLES_SHA")?;
    ensure!(revision.len() == 40 && revision.bytes().all(|b| b.is_ascii_hexdigit()));
    let dir = tempfile::tempdir()?;
    let mut ctx = crate::fixture();
    ctx.input = dir.path().to_str().unwrap().to_owned();
    let probe = |name: &str, body: &str| -> Result<bool> {
        let path = dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(&path, body)?;
        let supported = match plan(dir.path())? {
            Plan::Pods(paths) => pods::scan(&ctx, paths).is_ok(),
            Plan::Trivy => false,
            Plan::Skip => anyhow::bail!("manifest was not discovered"),
        };
        fs::remove_file(path)?;
        Ok(supported)
    };
    let control = "apiVersion: v1\nkind: Pod\nmetadata: {name: demo}\nspec:\n  containers:\n  - {name: demo, image: demo:1}\n";
    ensure!(
        probe("control.yaml", control)?,
        "native Pod scanner unavailable"
    );

    let mut pending = vec![root.clone()];
    let mut gaps = BTreeMap::<String, Vec<String>>::new();
    let mut total = 0;
    while let Some(folder) = pending.pop() {
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let path = entry.path();
            if ty.is_dir() && entry.file_name() != ".git" {
                pending.push(path);
                continue;
            }
            if !ty.is_file()
                || !matches!(
                    path.extension().and_then(|s| s.to_str()),
                    Some("yaml" | "yml")
                )
            {
                continue;
            }
            ensure!(entry.metadata()?.len() <= 1 << 20);
            let body = fs::read_to_string(&path)?;
            let mut kinds = body
                .lines()
                .filter_map(|s| s.strip_prefix("kind:"))
                .map(str::trim);
            let Some(first) = kinds.next() else { continue };
            if !body.lines().any(|s| s.starts_with("apiVersion:")) {
                continue;
            }
            total += 1;
            ensure!(total <= 2000);
            let relative = path.strip_prefix(&root)?.to_str().unwrap();
            if probe(relative, &body)? {
                continue;
            }
            let kind = if kinds.next().is_some() {
                "Multiple documents"
            } else if !first.is_empty()
                && first.len() <= 64
                && first.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                first
            } else {
                "Other"
            };
            ensure!(
                relative
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
            );
            gaps.entry(kind.to_owned())
                .or_default()
                .push(relative.to_owned());
        }
    }
    ensure!(
        total > 0 && probe("control.yaml", control)?,
        "empty corpus or unavailable scanner"
    );
    let count: usize = gaps.values().map(Vec::len).sum();
    let source = "https://github.com/kubernetes/examples";
    let mut report = format!(
        "**{count} of {total}** public [Kubernetes examples]({source}/tree/{revision}) would use full Trivy instead of native Rust. This measures fast-path coverage, not missing security findings.\n\nFiles are tested separately, including archived examples. Mixed trees can also trigger fallback.\n"
    );
    if count > 0 {
        writeln!(
            report,
            "\n| Kind | Files | Examples |\n| --- | ---: | --- |"
        )?;
        let mut rows: Vec<_> = gaps.into_iter().collect();
        rows.sort_by_key(|(_, files)| std::cmp::Reverse(files.len()));
        for (kind, mut files) in rows {
            files.sort_by_key(|path| (path.starts_with("_archived/"), path.clone()));
            let examples = files
                .iter()
                .take(3)
                .map(|p| format!("[`{p}`]({source}/blob/{revision}/{p})"))
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(report, "| {kind} | {} | {examples} |", files.len())?;
        }
    }
    ensure!(report.len() < 60_000);
    let result = serde_json::json!({"count":count, "body":report});
    fs::write(env::var("FALLBACK_REPORT")?, serde_json::to_vec(&result)?)?;
    Ok(())
}
