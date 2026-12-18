use super::{Context, Finding, Plan, list, native, plan, required, results, tool};
use anyhow::{Result, ensure};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fmt::Write,
    fs,
    path::PathBuf,
};

struct Snapshot {
    version: String,
    catalog: BTreeSet<String>,
    observed: BTreeSet<String>,
    excluded: BTreeSet<String>,
    paired: BTreeSet<String>,
    controls: Vec<Finding>,
    targets: BTreeSet<String>,
    findings: Vec<Finding>,
}

fn catalog(path: PathBuf) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
    let mut excluded = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().unwrap();
        if name == "test" && entry.file_type()?.is_dir() {
            continue;
        }
        ensure!(entry.file_type()?.is_file());
        if !name.ends_with(".rego") || name.ends_with("_test.rego") {
            continue;
        }
        ensure!(ids.len() < 2000 && entry.metadata()?.len() <= 1 << 20);
        let policy = fs::read_to_string(entry.path())?;
        let id = policy
            .lines()
            .find_map(|s| s.strip_prefix("#   id: "))
            .ok_or_else(|| anyhow::anyhow!("missing policy ID"))?;
        ensure!(
            !id.is_empty()
                && id.len() <= 64
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        );
        let disabled = match id {
            "KSV-0032" | "KSV-0033" | "KSV-0034" | "KSV-0035" | "DS-0024" => {
                policy.lines().any(|s| s == "#   deprecated: true")
            }
            "KCV-0013" => {
                policy.contains("#   frameworks:\n#     k8s-cis-1.23:")
                    && !policy.contains("#     default:")
            }
            _ => false,
        };
        if disabled {
            excluded.insert(id.to_owned());
        }
        ensure!(ids.insert(id.to_owned()));
    }
    ensure!(!ids.is_empty());
    Ok((ids, excluded))
}

fn config(ctx: &Context, binary: &str, scanners: &str) -> Result<Value> {
    tool::json(
        tool::binary(binary).args([
            "config",
            "--quiet",
            "--disable-telemetry",
            "--skip-version-check",
            "--ignorefile",
            "/dev/null",
            "--skip-check-update",
            "--cache-backend",
            "memory",
            "--misconfig-scanners",
            scanners,
            "--include-non-failures",
            "--format",
            "json",
            &ctx.input,
        ]),
        ctx.cli.timeout,
        &[0],
    )
}

fn control_ids() -> BTreeSet<String> {
    (48..=92)
        .map(|n| format!("KCV-{n:04}"))
        .chain(["KSV-0039".into(), "KSV-0040".into()])
        .collect()
}

fn paired(data: &Value) -> Result<BTreeSet<String>> {
    let mut ids = control_ids();
    let mut seen = BTreeSet::new();
    for row in results(data)? {
        let target = required(row, "Target")?;
        let expected = match target {
            "fail.yaml" => "FAIL",
            "pass.yaml" => "PASS",
            _ => anyhow::bail!("unexpected control file"),
        };
        ensure!(seen.insert(target));
        let mut checks = BTreeMap::new();
        for check in list(row, "Misconfigurations")? {
            let status = required(check, "Status")?;
            ensure!(matches!(status, "PASS" | "FAIL"));
            let id = required(check, "ID")?;
            if ids.contains(id) {
                ensure!(checks.insert(id, status).is_none());
            }
        }
        ids.retain(|id| checks.get(id.as_str()) == Some(&expected));
    }
    if seen.len() != 2 {
        ids.clear();
    }
    Ok(ids)
}

#[test]
fn controls_require_both_explicit_verdicts() -> Result<()> {
    let mut data = serde_json::json!({"SchemaVersion": 2, "Results": [
        {"Target": "fail.yaml", "Misconfigurations": [
            {"ID": "KSV-0039", "Status": "FAIL"}, {"ID": "KSV-0040", "Status": "FAIL"}
        ]},
        {"Target": "pass.yaml", "Misconfigurations": [
            {"ID": "KSV-0039", "Status": "PASS"}, {"ID": "KSV-0040", "Status": "FAIL"}
        ]}
    ]});
    assert_eq!(paired(&data)?, BTreeSet::from(["KSV-0039".to_owned()]));
    data["Results"][1]["Misconfigurations"] = serde_json::json!([]);
    assert!(paired(&data)?.is_empty());
    data["Results"].as_array_mut().unwrap().pop();
    assert!(paired(&data)?.is_empty());
    Ok(())
}

fn snapshot(ctx: &Context, fixtures: &Context, binary: &str, policies: &str) -> Result<Snapshot> {
    let info: Value = tool::json(
        tool::binary(binary).args(["version", "--format", "json"]),
        15,
        &[0],
    )?;
    let version = required(&info, "Version")?.to_owned();
    ensure!(version.len() <= 32 && version.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    let data = config(ctx, binary, "kubernetes")?;
    let mut observed = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for row in results(&data)? {
        targets.insert(required(row, "Target")?.to_owned());
        for check in list(row, "Misconfigurations")? {
            let id = required(check, "ID")?;
            ensure!(id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
            ensure!(matches!(check["Status"].as_str(), Some("PASS" | "FAIL")));
            observed.insert(id.to_owned());
        }
    }
    ensure!(!observed.is_empty(), "empty Kubernetes rule inventory");
    let (catalog, excluded) = catalog(env::var(policies)?.into())?;
    let controls = config(fixtures, binary, "kubernetes")?;
    Ok(Snapshot {
        version,
        catalog,
        excluded,
        paired: paired(&controls)?,
        controls: super::parse(fixtures, &controls)?,
        observed,
        targets,
        findings: super::parse(ctx, &data)?,
    })
}

fn coverage(pinned: &Snapshot, latest: &Snapshot) -> Result<(String, bool)> {
    let mut report = String::new();
    writeln!(
        report,
        "\n### Kubernetes rule IDs\n\nPublic observations include passes. Synthetic controls require both FAIL and PASS for the same ID. They test LimitRange and ResourceQuota (KSV-0039–0040) and synthetic NodeInfo (KCV-0048–0092), not native coverage or live nodes.\n\nReviewed profile exclusions in Trivy 0.77.0: KCV-0013 (CIS only), KSV-0032–0035 (deprecated).\n\n| Scope | Pinned | Latest | Latest only | Pinned only |\n| --- | ---: | ---: | --- | --- |"
    )?;
    let difference = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
        let ids = a.difference(b).cloned().collect::<Vec<_>>().join(", ");
        if ids.is_empty() {
            "none".to_owned()
        } else {
            ids
        }
    };
    let pinned_covered = &pinned.observed | &pinned.paired;
    let latest_covered = &latest.observed | &latest.paired;
    let expected = control_ids();
    for (label, a, b) in [
        ("Policy catalog", &pinned.catalog, &latest.catalog),
        (
            "Outside default profile",
            &pinned.excluded,
            &latest.excluded,
        ),
        ("Public examples", &pinned.observed, &latest.observed),
        ("Synthetic pairs", &pinned.paired, &latest.paired),
        ("Combined coverage", &pinned_covered, &latest_covered),
    ] {
        writeln!(
            report,
            "| {label} | {} | {} | {} | {} |",
            a.len(),
            b.len(),
            difference(b, a),
            difference(a, b)
        )?;
    }
    let mut covered = true;
    for (name, snapshot, combined) in [
        ("Pinned", pinned, &pinned_covered),
        ("Latest", latest, &latest_covered),
    ] {
        let active = &snapshot.catalog - &snapshot.excluded;
        for (reason, missing) in [
            (
                "missing or wrong control verdicts",
                &expected - &snapshot.paired,
            ),
            ("unexercised default IDs", &active - combined),
            ("unexpected IDs", combined - &active),
        ] {
            if !missing.is_empty() {
                covered = false;
                writeln!(
                    report,
                    "\n{name} {reason}: {}.",
                    missing.into_iter().collect::<Vec<_>>().join(", ")
                )?;
            }
        }
    }
    Ok((report, covered))
}

fn identical(actual: &crate::Report, expected: &crate::Report) -> Result<bool> {
    let a = tempfile::tempdir()?;
    let b = tempfile::tempdir()?;
    actual.write(a.path())?;
    expected.write(b.path())?;
    for name in ["findings.json", "findings.sarif"] {
        if fs::read(a.path().join(name))? != fs::read(b.path().join(name))? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn compare(
    body: &mut String,
    title: &str,
    actual: &[Finding],
    expected: &[Finding],
) -> Result<bool> {
    let index = |rows: &[Finding]| -> Result<BTreeMap<_, _>> {
        let mut map = BTreeMap::new();
        for row in rows {
            let mut fields = serde_json::to_value(row)?;
            fields.as_object_mut().unwrap().remove("line");
            ensure!(
                map.insert(row.fingerprint.clone(), (fields, row.line))
                    .is_none()
            );
        }
        Ok(map)
    };
    let actual = index(actual)?;
    let expected = index(expected)?;
    let mut changes = BTreeMap::<&str, [usize; 4]>::new();
    for (key, (row, line)) in &expected {
        let category = match actual.get(key) {
            None => 0,
            Some((other, _)) if other != row => 2,
            Some((_, start)) if start != line => 1,
            _ => continue,
        };
        changes.entry(required(row, "rule_id")?).or_default()[category] += 1;
    }
    for (key, (row, _)) in &actual {
        if !expected.contains_key(key) {
            changes.entry(required(row, "rule_id")?).or_default()[3] += 1;
        }
    }
    writeln!(
        body,
        "\n### {title}\n\n{} vs {} findings. {} rules differ.",
        actual.len(),
        expected.len(),
        changes.len()
    )?;
    let matches = changes.is_empty();
    if !matches {
        writeln!(
            body,
            "\n| Rule | Missing | Line only | Other changes | Extra |\n| --- | ---: | ---: | ---: | ---: |"
        )?;
        let mut totals = [0; 4];
        for (rule, counts) in changes {
            for (sum, n) in totals.iter_mut().zip(counts) {
                *sum += n;
            }
            let [missing, line, changed, extra] = counts;
            writeln!(
                body,
                "| `{rule}` | {missing} | {line} | {changed} | {extra} |"
            )?;
        }
        let [missing, line, changed, extra] = totals;
        writeln!(
            body,
            "| **Total** | {missing} | {line} | {changed} | {extra} |"
        )?;
    }
    Ok(matches)
}

#[test]
fn equal_counts_do_not_hide_drift() -> Result<()> {
    let finding = |key: &str, line| Finding {
        fingerprint: key.into(),
        rule_id: "KSV-0001".into(),
        line: Some(line),
        ..Default::default()
    };
    let mut changed = finding("metadata", 1);
    changed.title = "Updated title".into();
    let mut body = String::new();
    let matches = compare(
        &mut body,
        "fixture",
        &[finding("old", 1), finding("same", 2), changed],
        &[
            finding("new", 1),
            finding("same", 3),
            finding("metadata", 2),
        ],
    )?;
    assert!(!matches);
    assert!(compare(&mut body, "same", &[], &[])?);
    assert!(body.contains("| `KSV-0001` | 1 | 1 | 1 | 1 |"));
    Ok(())
}

#[test]
#[ignore = "requires both Trivy releases and the per-job decoder"]
fn docker_and_terraform() -> Result<()> {
    let mut ctx = crate::fixture();
    let mut report = String::new();
    let mut matched = true;
    for (case, verdict) in [("fail", "FAIL"), ("pass", "PASS")] {
        let root = fs::canonicalize(format!(
            "{}/../fixtures/iac/{case}",
            env!("CARGO_MANIFEST_DIR")
        ))?;
        ctx.input = root.to_str().unwrap().to_owned();
        let Plan::Native {
            paths,
            mixed: false,
            ..
        } = plan(&root)?
        else {
            anyhow::bail!("non-native fixture plan");
        };
        let super::Evaluated {
            findings, handled, ..
        } = native(&ctx, paths.clone())?;
        ensure!(paths == handled, "unexpected fallback");
        let mut actual = crate::Report::new();
        actual.findings = findings;
        let mut reference = crate::Report::new();
        super::fallback(&ctx, &mut reference, &[], true)?;
        ensure!(identical(&actual, &reference)?, "pinned fixture parity");
        for (binary, key) in [
            ("trivy", "PINNED_CHECKS"),
            ("trivy-latest", "LATEST_CHECKS"),
        ] {
            let (catalog, excluded) = catalog(PathBuf::from(env::var(key)?).join("../docker"))?;
            let mut expected = &catalog - &excluded;
            ensure!(expected.len() >= 27);
            expected.extend([26, 27, 37, 65, 96, 135].map(|n| format!("AWS-{n:04}")));
            let data = config(&ctx, binary, "dockerfile,terraform")?;
            for row in results(&data)? {
                for check in list(row, "Misconfigurations")? {
                    if check["Status"] == verdict {
                        expected.remove(required(check, "ID")?);
                    }
                }
            }
            ensure!(
                expected.is_empty(),
                "{binary} missing {verdict} verdicts: {expected:?}"
            );
            matched &= compare(
                &mut report,
                &format!("{case}: native vs {binary}"),
                &actual.findings,
                &super::parse(&ctx, &data)?,
            )?;
        }
    }
    println!("{report}");
    ensure!(matched, "fixture drift");
    Ok(())
}

#[test]
#[ignore = "requires kubernetes/examples, both Trivy releases, paikata-trivy and paikata-decode"]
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
            Plan::Native { paths, .. } => native(&ctx, paths).is_ok_and(|n| n.handled.len() == 1),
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

    let samples = tempfile::tempdir()?;
    let supported = tempfile::tempdir()?;
    let mut pending = vec![root.clone()];
    let mut gaps = BTreeMap::<String, Vec<String>>::new();
    let mut files = BTreeSet::new();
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
            let relative = path.strip_prefix(&root)?.to_str().unwrap();
            files.insert(relative.to_owned());
            ensure!(files.len() <= 2000);
            ensure!(
                relative
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
            );
            let sample = samples.path().join(relative);
            fs::create_dir_all(sample.parent().unwrap())?;
            fs::write(&sample, &body)?;
            if probe(relative, &body)? {
                let copy = supported.path().join(relative);
                fs::create_dir_all(copy.parent().unwrap())?;
                fs::hard_link(sample, copy)?;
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
            gaps.entry(kind.to_owned())
                .or_default()
                .push(relative.to_owned());
        }
    }
    let total = files.len();
    ensure!(
        total > 0 && probe("control.yaml", control)?,
        "empty corpus or unavailable scanner"
    );
    let Plan::Native {
        paths,
        mixed: false,
        ..
    } = plan(supported.path())?
    else {
        anyhow::bail!("no native Kubernetes examples");
    };
    ctx.input = samples.path().to_str().unwrap().to_owned();
    let mut fixtures = crate::fixture();
    fixtures.input = fs::canonicalize(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/kubernetes"
    ))?
    .to_str()
    .unwrap()
    .to_owned();
    let pinned = snapshot(&ctx, &fixtures, "trivy", "PINNED_CHECKS")?;
    let latest = snapshot(&ctx, &fixtures, "trivy-latest", "LATEST_CHECKS")?;
    let (inventory, covered) = coverage(&pinned, &latest)?;
    let common: BTreeSet<_> = pinned.targets.intersection(&latest.targets).collect();
    ensure!(pinned.targets.is_subset(&files) && latest.targets.is_subset(&files));
    ensure!(!common.is_empty(), "no comparable Kubernetes files");
    let invalid: BTreeSet<_> = super::manifests(&ctx)?
        .issues
        .into_iter()
        .filter(|issue| matches!(issue.code, super::IssueCode::InvalidKubernetesSyntax))
        .map(|issue| issue.file)
        .collect();
    let split = |findings: Vec<Finding>| -> (Vec<_>, Vec<_>) {
        findings
            .into_iter()
            .filter(|f| f.file.as_ref().is_some_and(|p| common.contains(p)))
            .partition(|f| paths.binary_search(f.file.as_ref().unwrap()).is_ok())
    };
    let (_, pinned_other) = split(pinned.findings);
    let (latest_native, latest_other) = split(latest.findings);
    ctx.input = supported.path().to_str().unwrap().to_owned();
    let mut stable = crate::Report::new();
    stable.findings = latest_native;
    super::review(&ctx, &mut stable)?;
    let mut native = crate::Report::new();
    let super::Evaluated {
        findings, handled, ..
    } = super::native(&ctx, paths.clone())?;
    ensure!(handled == paths, "incomplete native batch");
    native.findings = findings;
    let mut reference = crate::Report::new();
    super::fallback(&ctx, &mut reference, &[], true)?;
    let parity = identical(&native, &reference)?;
    let mut actual = crate::Report::new();
    super::scan(&fixtures, &mut actual, plan(fixtures.input.as_ref())?)?;
    let mut expected = crate::Report::new();
    expected.findings = pinned.controls;
    let control_parity = identical(&actual, &expected)?;
    let count: usize = gaps.values().map(Vec::len).sum();
    let source = "https://github.com/kubernetes/examples";
    let examples = |paths: &[String]| {
        paths
            .iter()
            .take(3)
            .map(|p| format!("[`{p}`]({source}/blob/{revision}/{p})"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut report = format!(
        "**Pinned Trivy {} · Latest stable [Trivy {}](https://github.com/aquasecurity/trivy/releases/tag/v{})**\n\n[Public Kubernetes examples]({source}/tree/{revision}): {total} files including archived examples. {} native; {count} require full Trivy. {} files lack a result from one or both versions and are excluded from latest comparisons, not counted as clean.\n\nNative JSON and SARIF vs pinned fallback: **{}**.\n",
        pinned.version,
        latest.version,
        latest.version,
        total - count,
        total - common.len(),
        if parity { "byte-identical" } else { "MISMATCH" }
    );
    for (label, targets) in [("Pinned", &pinned.targets), ("Latest", &latest.targets)] {
        let (invalid, unknown): (Vec<_>, Vec<_>) = files
            .difference(targets)
            .cloned()
            .partition(|p| invalid.contains(p));
        for (reason, absent) in [
            ("invalid Kubernetes syntax", invalid),
            ("unexplained", unknown),
        ] {
            if !absent.is_empty() {
                writeln!(
                    report,
                    "\n{label}: {} files without results ({reason}), including {}.",
                    absent.len(),
                    examples(&absent)
                )?;
            }
        }
    }
    report.push_str(&inventory);
    writeln!(
        report,
        "\nMissing and extra are relative to the second scanner. Changed means the same fingerprint has different fields, including locations."
    )?;
    writeln!(
        report,
        "\nSynthetic JSON and SARIF vs pinned Trivy: **{}**.",
        if control_parity {
            "byte-identical"
        } else {
            "MISMATCH"
        }
    )?;
    let controls_match = compare(
        &mut report,
        "Scanner vs latest Trivy · synthetic controls",
        &actual.findings,
        &latest.controls,
    )?;
    if !parity {
        compare(
            &mut report,
            "Rust vs pinned Trivy",
            &native.findings,
            &reference.findings,
        )?;
    }
    native
        .findings
        .retain(|f| f.file.as_ref().is_some_and(|p| common.contains(p)));
    let native_match = compare(
        &mut report,
        "Rust vs latest Trivy · native files",
        &native.findings,
        &stable.findings,
    )?;
    let fallback_match = compare(
        &mut report,
        "Pinned vs latest Trivy · fallback files",
        &pinned_other,
        &latest_other,
    )?;
    writeln!(
        report,
        "\n### Native coverage gaps\n\n**{count} of {total}** files require full Trivy. This does not imply missing findings. Mixed trees can also trigger fallback."
    )?;
    if count > 0 {
        writeln!(
            report,
            "\n| Kind | Files | Examples |\n| --- | ---: | --- |"
        )?;
        let mut rows: Vec<_> = gaps.into_iter().collect();
        rows.sort_by_key(|(_, files)| std::cmp::Reverse(files.len()));
        for (kind, mut files) in rows {
            files.sort_by_key(|path| (path.starts_with("_archived/"), path.clone()));
            writeln!(
                report,
                "| {kind} | {} | {} |",
                files.len(),
                examples(&files)
            )?;
        }
    }
    ensure!(report.len() < 60_000);
    let matched = parity
        && control_parity
        && controls_match
        && covered
        && pinned.excluded == latest.excluded
        && native_match
        && fallback_match
        && pinned.catalog == latest.catalog
        && pinned.observed == latest.observed
        && pinned.targets == latest.targets
        && latest.targets.iter().eq(paths.iter())
        && files
            .difference(&latest.targets)
            .all(|p| invalid.contains(p));
    let result = serde_json::json!({"body":report, "matched":matched});
    fs::write(env::var("FALLBACK_REPORT")?, serde_json::to_vec(&result)?)?;
    ensure!(parity, "native reports differ from pinned Trivy");
    ensure!(
        control_parity && pinned.paired == control_ids(),
        "pinned synthetic controls failed"
    );
    Ok(())
}

fn terraform_examples(report: &mut String) -> Result<(bool, bool)> {
    let dir = PathBuf::from(env::var("TERRAFORM_EXAMPLES")?);
    let mut matched = true;
    let mut complete = true;
    writeln!(
        report,
        "\n### Pinned public Terraform inputs\n\n| Snapshot | Native files | Fallback files by first reason |\n| --- | ---: | --- |"
    )?;
    for (name, total, expected) in [
        ("aws", 105, 0),
        ("azure", 30, 0),
        ("gcp", 20, 7),
        ("credentials", 48, 8),
        ("dependencies", 4, 4),
        ("expressions", 3, 3),
    ] {
        let root = fs::canonicalize(dir.join(name))?;
        let mut ctx = crate::fixture();
        ctx.input = root.to_str().unwrap().to_owned();
        let Plan::Native {
            paths,
            mixed: false,
            manifests,
            ..
        } = plan(&root)?
        else {
            anyhow::bail!("unexpected public fixture plan: {name}")
        };
        ensure!(paths.len() == total && manifests == total);
        let mut data = super::decode(&ctx, &paths)?;
        let reasons = std::mem::take(&mut data.terraform_fallback);
        let evaluated = super::evaluate(&ctx, paths, data)?;
        let (handled, reviewed) = (evaluated.handled, evaluated.reviewed);
        let count = handled.len();
        ensure!(reviewed == total);
        ensure!(
            count + reasons.values().sum::<usize>() == total,
            "unexpected Rust fallback: {name}"
        );
        let reasons = reasons
            .into_iter()
            .map(|(key, n)| format!("{key}: {n}"))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            report,
            "| {name} | {count}/{total} | {} |",
            if reasons.is_empty() { "none" } else { &reasons }
        )?;
        complete &= count == total;
        if count < expected {
            writeln!(
                report,
                "| {name} regression | expected at least {expected} | |"
            )?;
            matched = false;
        }
        let mut actual = crate::Report::new();
        super::scan(&ctx, &mut actual, plan(&root)?)?;
        let mut reference = crate::Report::new();
        super::fallback(&ctx, &mut reference, &[], true)?;
        if !identical(&actual, &reference)? {
            writeln!(report, "| {name} drift | JSON or SARIF mismatch | |")?;
            matched = false;
        }
    }
    Ok((matched, complete))
}

fn terraform_inventory() -> Result<BTreeMap<String, Vec<String>>> {
    let mut rows = BTreeMap::new();
    for line in fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/terraform.tsv"
    ))?
    .lines()
    .skip(1)
    {
        let row: Vec<_> = line.split('\t').map(String::from).collect();
        ensure!(row.len() == 10 && rows.insert(row[2].clone(), row).is_none());
    }
    ensure!(rows.len() == 366);
    Ok(rows)
}

#[test]
fn terraform_matrix_covers_rust_rules() -> Result<()> {
    let inventory = terraform_inventory()?;
    let ids = inventory
        .values()
        .filter(|r| r[4] == "native")
        .map(|r| r[2].as_str())
        .collect::<BTreeSet<_>>();
    let implemented = include_str!("terraform.rs")
        .split('"')
        .filter(|s| {
            s.split_once('-').is_some_and(|(prefix, n)| {
                prefix.bytes().all(|b| b.is_ascii_uppercase())
                    && n.len() == 4
                    && n.bytes().all(|b| b.is_ascii_digit())
            })
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(ids, implemented);
    ensure!(ids.len() >= 320);
    Ok(())
}

#[test]
#[ignore = "requires TERRAFORM_EXAMPLES, trivy, trivy-latest, paikata-trivy and paikata-decode"]
fn terraform_parity() -> Result<()> {
    let mut ctx = crate::fixture();
    let mut report = String::new();
    let mut matched = true;
    let inventory = terraform_inventory()?;
    let mut controls = 0;
    let mut gaps = Vec::new();
    for row in inventory.values() {
        if row[4] == "native" {
            controls += 1;
        }
        if row[4] == "fallback-only" {
            gaps.push(row[2].as_str());
        }
    }
    ensure!(controls >= 320);
    for case in ["fail", "pass", "defaults", "expressions", "fallback"] {
        let root = if case == "fallback" {
            fs::canonicalize(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../fixtures/terraform-fallback"
            ))?
        } else {
            fs::canonicalize(format!(
                "{}/../fixtures/terraform/{case}",
                env!("CARGO_MANIFEST_DIR")
            ))?
        };
        ctx.input = root.to_str().unwrap().to_owned();
        let Plan::Native {
            paths,
            mixed: false,
            manifests,
            ..
        } = plan(&root)?
        else {
            anyhow::bail!("non-native Terraform fixture plan")
        };
        let super::Evaluated {
            findings,
            handled,
            reviewed,
            ..
        } = native(&ctx, paths.clone())?;
        ensure!(manifests == reviewed);
        let mut actual = crate::Report::new();
        if case == "fallback" {
            ensure!(handled == ["independent/main.tofu"]);
            ensure!(findings.len() == 1 && findings[0].rule_id == "AWS-0037");
            super::scan(&ctx, &mut actual, plan(&root)?)?;
        } else {
            ensure!(paths == handled, "unexpected fallback in {case}");
            actual.findings = findings;
        }
        let mut reference = crate::Report::new();
        super::fallback(&ctx, &mut reference, &[], true)?;
        matched &= identical(&actual, &reference)?;
        let correction: Vec<_> = reference
            .findings
            .extract_if(.., |f| case == "fail" && f.rule_id == "AWS-0346")
            .collect();
        for binary in ["paikata-trivy", "trivy", "trivy-latest"] {
            let data = config(&ctx, binary, "terraform")?;
            let mut observed = BTreeMap::new();
            let stock = binary != "paikata-trivy" && case == "fail";
            let mut wildcard = None;
            for result in results(&data)? {
                for check in list(result, "Misconfigurations")? {
                    let id = required(check, "ID")?;
                    let status = required(check, "Status")?;
                    ensure!(matches!(status, "PASS" | "FAIL"));
                    let row = inventory
                        .get(id)
                        .ok_or_else(|| anyhow::anyhow!("unknown policy: {id}"))?;
                    ensure!(
                        required(check, "Severity")? == row[3],
                        "severity drift: {id}"
                    );
                    if stock && id == "AWS-0346" {
                        ensure!(
                            status == "PASS" && wildcard.replace(check).is_none(),
                            "{binary}: review the AWS-0346 adapter correction"
                        );
                    }
                    let prior = observed.entry(id).or_insert("PASS");
                    if status == "FAIL" {
                        *prior = status;
                    }
                }
            }
            if case == "fallback" {
                for id in &gaps {
                    ensure!(
                        observed.contains_key(id),
                        "missing fallback verdict for {id}"
                    );
                }
            }
            for row in inventory.values().filter(|r| r[4] == "native") {
                let id = row[2].as_str();
                let expected = match case {
                    "fail" if stock && id == "AWS-0346" => "PASS",
                    "fail" => "FAIL",
                    "pass" => "PASS",
                    "defaults" => &row[7],
                    _ => continue,
                };
                if observed.get(id).copied().unwrap_or("-") != expected {
                    writeln!(
                        report,
                        "{binary}: missing or changed {case} control for {id} (expected {expected})."
                    )?;
                    matched = false;
                }
            }
            let mut title = format!("{case}: Paikata vs {binary}");
            let compared = if stock {
                let rule = wildcard.ok_or_else(|| anyhow::anyhow!("missing AWS-0346 verdict"))?;
                let hit = |resource, line| {
                    super::finding(&ctx, rule, "iac", "services.tf", resource, Some(line))
                };
                matched &= compare(
                    &mut report,
                    &format!("AWS-0346: expected additions to {binary} (stock returns PASS)"),
                    &correction,
                    &[
                        hit("aws_iam_policy.permissions", 113)?,
                        hit("aws_iam_role_policy.worker", 122)?,
                    ],
                )?;
                title.push_str(" excluding the two verified additions");
                &reference.findings
            } else {
                &actual.findings
            };
            matched &= compare(&mut report, &title, compared, &super::parse(&ctx, &data)?)?;
        }
    }
    let (parity, covered) = terraform_examples(&mut report)?;
    matched &= parity;
    println!("{report}");
    if let Some(path) = env::var_os("TERRAFORM_REPORT") {
        let summary = format!(
            "**{controls} native IDs with paired controls, {} total catalog entries.**\n\nMissing positive Terraform controls ({}): {}.\n\n{report}",
            inventory.len(),
            gaps.len(),
            if gaps.is_empty() {
                "none".into()
            } else {
                gaps.join(", ")
            }
        );
        fs::write(
            path,
            serde_json::to_vec(
                &serde_json::json!({"body":summary,"matched":matched,"complete":matched && covered && gaps.is_empty()}),
            )?,
        )?;
    }
    ensure!(matched, "Terraform drift or missing controls");
    Ok(())
}
