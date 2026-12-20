mod agent;
mod cloud;
mod cluster;
mod dependency;
mod deployed;
mod deps;
mod enrich;
mod eol;
mod history;
mod image;
mod metrics;
mod parsers;
mod psa;
mod reachability;
mod report;
mod runner;
mod sbom;
pub mod scanners;
mod tool;
mod upgrade;
mod verify;
mod web;
mod worker;

use anyhow::{Context as _, Result, ensure};
use clap::{Parser, Subcommand};
use report::{Finding, Reason, Report, Severity};
use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    name = "paikata",
    version,
    about = "Run local security checks and export findings"
)]
struct Cli {
    #[command(subcommand)]
    command: Mode,
    #[arg(long, global = true, default_value = "paikata-results")]
    out: PathBuf,
    /// Stable project, image or cluster identifier for scopes and rechecks.
    #[arg(long, global = true)]
    target: Option<String>,
    #[arg(long, global = true, default_value_t = 600)]
    timeout: u64,
    #[arg(long, global = true, ignore_case = true)]
    fail_on: Option<Severity>,
    #[arg(long, global = true)]
    ignore_unfixed: bool,
    #[arg(long, global = true)]
    offline: bool,
    /// Write Prometheus job metrics and, in worker mode, cumulative counters.
    #[arg(long, global = true)]
    metrics: bool,
    #[arg(skip)]
    stats: std::sync::Mutex<metrics::Stats>,
    #[arg(skip)]
    feeds: std::sync::OnceLock<Result<ureq::Agent, Reason>>,
    #[arg(skip)]
    staged: Option<worker::Staged>,
    #[arg(long, global = true, conflicts_with = "offline")]
    enrich: bool,
}

impl Cli {
    fn cached_databases(&self) -> bool {
        self.offline || matches!(self.command, Mode::Run(_))
    }
}

#[derive(Subcommand)]
#[command(defer = true)]
enum Mode {
    /// Run one hosted repository job at an exact commit using prewarmed Trivy and OSV databases.
    Run(runner::Job),
    /// Process offline Git bundles and saved inventories sequentially over stdin.
    Worker(worker::Worker),
    /// Check a source checkout and generate a CycloneDX SBOM.
    Scan { path: PathBuf },
    /// Repack an idle OSV cache into a new indexed snapshot for offline workers.
    PrepareOsvCache { source: PathBuf, dest: PathBuf },
    /// Check Scala syntax in a file, a directory of .scala files, or stdin (-). No security scan.
    ScalaSyntax { path: PathBuf },
    /// Inventory a container reference or local image archive and check its SBOM.
    Image {
        reference: String,
        #[arg(long)]
        archive: bool,
    },
    /// Evaluate one offline provider JSON export. Requires --target.
    Cloud { kind: cloud::Kind, path: PathBuf },
    /// Require a signed SLSA v1 statement matching the artifact and builder. Requires --target.
    Verify(verify::Verify),
    /// Check a cluster with an explicit read-only kubeconfig.
    Cluster {
        #[arg(long, env = "KUBECONFIG")]
        kubeconfig: PathBuf,
    },
    /// Evaluate rendered workload manifests against a Kubernetes Pod Security Standard.
    Psa {
        path: PathBuf,
        #[arg(long, default_value = "restricted", value_parser = ["baseline", "restricted"])]
        level: String,
        /// Kubernetes 1.x policy minor version, not the cluster version.
        #[arg(long, default_value_t = 34, value_parser = clap::value_parser!(u8).range(0..=34))]
        minor: u8,
    },
    /// Match a saved Kubernetes PodList to local CycloneDX container inventories.
    Deployed {
        pods: PathBuf,
        #[arg(long = "sbom", required = true)]
        sboms: Vec<PathBuf>,
    },
    /// Run a passive baseline or import a saved report for an HTTP(S) origin.
    Web {
        url: String,
        /// Read ZAP JSON locally instead of starting ZAP or contacting the origin.
        #[arg(long, value_name = "FILE", conflicts_with = "enrich")]
        zap_report: Option<PathBuf>,
    },
    /// Generate from a directory or recheck an existing CycloneDX file.
    Sbom {
        path: PathBuf,
        #[arg(long, hide = true, requires_all = ["offline", "target"])]
        worker_sha256: Option<String>,
    },
    /// Download common Maven parent POMs and BOMs from Maven Central into a new advisory snapshot.
    MavenMirror {
        dest: PathBuf,
        /// An earlier mirror whose POMs are reused instead of downloaded again.
        #[arg(long)]
        previous: Option<PathBuf>,
    },
}

#[test]
fn only_the_selected_command_builds_its_arguments() {
    use clap::CommandFactory;
    let mut cli = Cli::command();
    cli.try_get_matches_from_mut(["paikata", "--metrics", "worker", "acme", "--bundles", "in"])
        .unwrap();
    let worker = cli.find_subcommand("worker").unwrap();
    let cluster = cli.find_subcommand("cluster").unwrap();
    assert!(worker.get_arguments().any(|a| a.get_id() == "bundles"));
    assert!(!cluster.get_arguments().any(|a| a.get_id() == "kubeconfig"));
}

fn regular_file(path: &Path) -> Result<fs::File> {
    Ok(file_size(path)?.0)
}
fn file_size(path: &Path) -> Result<(fs::File, u64)> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    ensure!(meta.is_file(), "expected regular file");
    Ok((f, meta.len()))
}

struct Hashed<R>(R, sha2::Sha256);

impl<R: std::io::Read> std::io::Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        let n = self.0.read(buf)?;
        self.1.update(&buf[..n]);
        Ok(n)
    }
}

fn evidence(path: &Path, limit: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    regular_file(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(!bytes.is_empty(), Reason::ExtractionFailed);
    ensure!(bytes.len() as u64 <= limit, Reason::ResourceLimit);
    Ok(bytes)
}

struct Context<'a> {
    python: parsers::py::Trees,
    rust: parsers::rust::Trees,
    cli: &'a Cli,
    input: String,
    target: String,
}

impl Context<'_> {
    fn scope(&self, kind: &str) -> String {
        format!("{kind}:{}", self.target)
    }

    fn file(&self, path: &str) -> Option<String> {
        let path = Path::new(path);
        let rel = path.strip_prefix(&self.input).unwrap_or(path);
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return None;
        }
        rel.to_str()
            .map(|s| s.trim_start_matches("./").to_owned())
            .filter(|s| !s.is_empty())
    }
}

trait Analysis {
    fn name(&self) -> &'static str;
    fn prefixes(&self) -> &'static [&'static str];
    fn run(&self, ctx: &Context, findings: &mut Vec<Finding>) -> Result<()>;
    /// Files behind an incomplete result, reported whether or not `run` failed.
    fn issues(&self) -> Vec<scanners::trivy::ConfigurationIssue> {
        Vec::new()
    }
}

fn check(analysis: &dyn Analysis, ctx: &Context, report: &mut Report) {
    if let Err(error) = ctx.cli.timed(analysis.prefixes()[0], || {
        analysis.run(ctx, &mut report.findings)
    }) {
        eprintln!("{}: incomplete", analysis.name());
        for prefix in analysis.prefixes() {
            report.record(ctx.scope(prefix), &error);
        }
    }
    report.configuration_issues.extend(analysis.issues());
}

const DEPENDENCIES: [&str; 6] = ["deps", "license", "malware", "sbom", "remediation", "eol"];

fn discover(root: &str) -> (scanners::trivy::Plan, scanners::opengrep::Sast) {
    scanners::trivy::discover(Path::new(root)).unwrap_or_else(|_| {
        (
            scanners::trivy::Plan::Trivy,
            scanners::opengrep::Sast::all(),
        )
    })
}

/// Selects the checks a pull request's changed paths can affect. Any unexpected diff takes the full scan.
fn changes(ctx: &Context, merge_base: &str) -> Option<runner::Diff> {
    let Mode::Run(job) = &ctx.cli.command else {
        return None;
    };
    let base = job.diff_base.as_deref()?;
    let mut diff =
        runner::changes(Path::new(&ctx.input), base, merge_base, ctx.cli.timeout).ok()?;
    let full = &mut diff.changes.full;
    let ignore = |p: &str| p.ends_with(".semgrepignore") || p.ends_with(".opengrepignore");
    if diff.custom_ignore || diff.paths.iter().any(|(p, _)| ignore(p)) {
        full.push("sast");
    }
    let skip = |root: &Path| {
        matches!(
            scanners::trivy::discover(root),
            Ok((scanners::trivy::Plan::Skip, _))
        )
    };
    if !skip(diff.tree.path()) || !skip(diff.removed.path()) {
        full.push("iac");
    }
    if diff
        .paths
        .iter()
        .any(|(p, _)| agent::CONFIGS.contains(&p.as_str()))
    {
        full.push("agent");
    }
    if diff
        .paths
        .iter()
        .any(|(p, exec)| *exec || !deps::unrelated(p))
    {
        full.extend(DEPENDENCIES);
    }
    Some(diff)
}

fn check_source(ctx: &Context, report: &mut Report) -> Result<Option<serde_json::Value>> {
    // History covers the pull request's commits whenever the merge base resolves, even on a full scan.
    let history_base = match &ctx.cli.command {
        Mode::Run(runner::Job {
            history_base: Some(base),
            ..
        }) => runner::history_base(Path::new(&ctx.input), base, ctx.cli.timeout).ok(),
        _ => None,
    };
    let merge_base = match &ctx.cli.command {
        Mode::Run(runner::Job {
            diff_base: Some(base),
            ..
        }) => runner::merge_base(Path::new(&ctx.input), base, ctx.cli.timeout).ok(),
        _ => history_base.clone(),
    };
    let diff = merge_base.as_deref().and_then(|m| changes(ctx, m));
    let tree = match &diff {
        Some(diff) => Some(Context {
            rust: Default::default(),
            python: Default::default(),
            cli: ctx.cli,
            input: diff
                .tree
                .path()
                .to_str()
                .context("expected UTF-8 path")?
                .to_owned(),
            target: ctx.target.clone(),
        }),
        None => None,
    };
    let runs = |kind| diff.as_ref().is_none_or(|d| d.changes.full.contains(&kind));
    let files = tree.as_ref().unwrap_or(ctx);
    let code_root = if runs("sast") { ctx } else { files };
    let dependencies = runs("deps");
    let secrets = scanners::gitleaks::Tree::default();
    let mut credentials = Report::new();
    let mut history = Report::new();
    let sources = std::ptr::eq(code_root, files).then(|| secrets.sources.clone());
    let mut code = Report::new();
    let mut iac = Report::new();
    let (failures, bom) = std::thread::scope(|scope| {
        let (ready, first) = std::sync::mpsc::channel();
        let done = ready.clone();
        let results = &mut credentials;
        let tree_check = scope.spawn(move || {
            check(&secrets, files, results);
            let _ = done.send(());
        });
        // The native history screen is short and CPU-bound; the policy tools wait for it briefly.
        let (screened, history_ready) = std::sync::mpsc::channel();
        let history_check = scope.spawn(|| {
            check(
                &history::History(merge_base.as_deref(), screened),
                ctx,
                &mut history,
            );
        });
        let mut prepared = dependencies
            .then(|| ctx.cli.timed("deps", || deps::prepare(ctx)))
            .flatten();
        let extracted = prepared.as_mut().and_then(|p| p.osv.take());
        let packages = dependencies.then(|| {
            scope.spawn(move || {
                let result = ctx
                    .cli
                    .timed("osv_source", || scanners::osv::source(ctx, extracted));
                let _ = ready.send(());
                result
            })
        });
        // On small workers, let either initial scan free a lane before starting the other CPU-heavy tools.
        if dependencies && tool::parallelism() <= 2 {
            let _ = first.recv();
        }
        let _ = history_ready.recv_timeout(std::time::Duration::from_secs(2));
        // Trivy config uses a memory cache and doesn't open either vulnerability database.
        let policies = scope.spawn(|| {
            let (plan, mut sast) = ctx.cli.timed("iac", || {
                let (plan, sast) = discover(&code_root.input);
                if !runs("iac") {
                    (scanners::trivy::Plan::Skip, sast)
                } else if std::ptr::eq(code_root, ctx) {
                    (plan, sast)
                } else {
                    (discover(&ctx.input).0, sast)
                }
            });
            std::thread::scope(|scope| {
                if let Some(sources) = sources {
                    sast.sources = sources;
                }
                scope.spawn(|| check(&sast, code_root, &mut code));
                if let Err(error) = ctx
                    .cli
                    .timed("iac", || scanners::trivy::scan(ctx, &mut iac, plan))
                {
                    eprintln!("infrastructure as code: incomplete");
                    iac.record(ctx.scope("iac"), &error);
                }
            });
            if runs("agent") {
                check(&agent::Agent, ctx, &mut code);
            }
        });
        let inventory = dependencies
            .then(|| {
                ctx.cli
                    .timed("deps", || {
                        deps::source(ctx, Some(&mut report.findings), prepared)
                    })
                    .inspect_err(|error| {
                        eprintln!("dependencies and licenses: incomplete");
                        for prefix in ["deps", "license"] {
                            report.fail(ctx.scope(prefix), Reason::classify(error));
                        }
                    })
                    .ok()
            })
            .flatten();
        // Don't publish an inventory into a tree that other checks are still reading.
        let outside = matches!(ctx.cli.command, Mode::Run(_))
            || ctx
                .cli
                .out
                .canonicalize()
                .is_ok_and(|out| !out.starts_with(&ctx.input));
        let failures = report.failed_scopes.len();
        let mut generate = || {
            if dependencies {
                check(
                    &sbom::Inventory(inventory.as_ref(), Default::default(), Default::default()),
                    ctx,
                    report,
                )
            }
        };
        if outside {
            generate();
        }
        tree_check.join().unwrap();
        let scan = packages.map(|p| p.join().unwrap());
        if !outside {
            policies.join().unwrap();
            history_check.join().unwrap();
            generate();
        }
        let Some(scan) = scan else {
            return (failures, Ok(None));
        };
        let bom = sbom::packages(
            ctx,
            report,
            0,
            Some(scan),
            inventory.and_then(|s| s.snapshot),
            None,
        );
        ctx.cli.timed("remediation", || {
            upgrade::check_manifests(ctx, &mut report.findings)
        });
        check(&reachability::Usage::default(), ctx, report);
        (failures, bom)
    });
    let findings = report.findings.partition_point(|f| f.tool == "trivy");
    report.findings.splice(
        findings..findings,
        [
            credentials.findings,
            history.findings,
            code.findings,
            iac.findings,
        ]
        .into_iter()
        .flatten(),
    );
    report.configuration_issues.splice(
        0..0,
        [iac.configuration_issues, code.configuration_issues]
            .into_iter()
            .flatten(),
    );
    scanners::trivy::ConfigurationIssue::dedup(&mut report.configuration_issues);
    report.diagnostics.splice(
        failures..failures,
        [
            credentials.diagnostics,
            history.diagnostics,
            code.diagnostics,
            iac.diagnostics,
        ]
        .into_iter()
        .flatten(),
    );
    report.failed_scopes.splice(
        failures..failures,
        [
            credentials.failed_scopes,
            history.failed_scopes,
            code.failed_scopes,
            iac.failed_scopes,
        ]
        .into_iter()
        .flatten(),
    );
    report.skipped_scopes.extend(
        [
            credentials.skipped_scopes,
            history.skipped_scopes,
            code.skipped_scopes,
            iac.skipped_scopes,
        ]
        .into_iter()
        .flatten(),
    );
    report.changes = diff.map(|d| d.changes);
    report.history = history_base.map(|base| report::HistoryRange { base });
    bom
}

#[cfg(test)]
fn fixture() -> Context<'static> {
    Context {
        rust: Default::default(),
        python: Default::default(),
        cli: Box::leak(Box::new(Cli::parse_from(["paikata", "scan", "/data/repo"]))),
        input: "/data/repo".into(),
        target: "repo".into(),
    }
}

pub fn main() -> Result<ExitCode> {
    let mut cli = Cli::parse();
    let started = std::time::Instant::now();
    let worker_job = match &cli.command {
        Mode::Run(job) => job.warm_config,
        Mode::Sbom { worker_sha256, .. } => worker_sha256.is_some(),
        _ => false,
    };
    let memory = (cli.metrics
        && !worker_job
        && !matches!(
            cli.command,
            Mode::Worker(_)
                | Mode::PrepareOsvCache { .. }
                | Mode::MavenMirror { .. }
                | Mode::ScalaSyntax { .. }
        ))
    .then(metrics::Monitor::start)
    .flatten();
    if let Some(name) = &cli.target {
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"./:_-".contains(&b)),
            "invalid target identifier"
        );
    }
    let mut report = Report::new();
    let mut checkout = None;
    let (input, target) = match &cli.command {
        Mode::Worker(worker) => return worker.serve(&cli),
        Mode::ScalaSyntax { path } => return parsers::scala::run(path, cli.timeout),
        Mode::PrepareOsvCache { source, dest } => {
            scanners::osv::prepare(source, dest)?;
            return Ok(ExitCode::SUCCESS);
        }
        Mode::MavenMirror { dest, previous } => {
            scanners::osv::pom::mirror(dest, previous.as_deref())?;
            return Ok(ExitCode::SUCCESS);
        }
        Mode::Cloud { path, .. } | Mode::Verify(verify::Verify { artifact: path, .. }) => {
            ensure!(cli.target.is_some(), "provide a stable --target identifier");
            ensure!(!cli.enrich, "offline checks do not support enrichment");
            (
                path.to_str()
                    .ok_or_else(|| anyhow::anyhow!("expected UTF-8 path"))?
                    .to_owned(),
                String::new(),
            )
        }
        Mode::Run(job) => {
            let dir = cli.timed("checkout", || job.checkout(&cli))?;
            let input = dir
                .path()
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("expected UTF-8 path"))?
                .to_owned();
            checkout = Some(dir);
            report.source = Some(job.source.clone());
            (
                input,
                runner::target(&job.source.host, &job.source.repository),
            )
        }
        Mode::Sbom {
            path,
            worker_sha256: Some(digest),
        } => {
            let staged = worker::stage_inventory(path, digest)?;
            let input = staged
                .file
                .path()
                .to_str()
                .context("expected UTF-8 path")?
                .to_owned();
            cli.staged = Some(staged);
            (input, String::new())
        }
        Mode::Scan { path }
        | Mode::Psa { path, .. }
        | Mode::Sbom { path, .. }
        | Mode::Cluster { kubeconfig: path }
        | Mode::Deployed { pods: path, .. } => {
            if matches!(cli.command, Mode::Psa { .. }) {
                ensure!(
                    !path.is_symlink(),
                    "expected a manifest file or directory, not a link"
                );
            }
            let path = path.canonicalize()?;
            match cli.command {
                Mode::Scan { .. } => ensure!(path.is_dir(), "expected a source directory"),
                Mode::Deployed { .. } => ensure!(path.is_file(), "expected a PodList file"),
                Mode::Cluster { .. } => ensure!(path.is_file(), "expected a kubeconfig file"),
                _ => ensure!(
                    path.is_dir() || path.is_file(),
                    "expected a file or directory"
                ),
            }
            let target = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("root")
                .to_owned();
            (
                path.to_str()
                    .ok_or_else(|| anyhow::anyhow!("expected UTF-8 path"))?
                    .to_owned(),
                target,
            )
        }
        Mode::Image {
            reference,
            archive: true,
        } => {
            let path = Path::new(reference).canonicalize()?;
            ensure!(path.is_file(), "expected an image archive");
            (
                path.to_string_lossy().into_owned(),
                path.file_name().unwrap().to_string_lossy().into_owned(),
            )
        }
        Mode::Image { reference, .. } => {
            ensure!(
                !reference.is_empty()
                    && !reference.starts_with('-')
                    && reference.split_once('@').is_none_or(|(_, digest)| {
                        digest.strip_prefix("sha256:").is_some_and(|s| {
                            s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                    })
                    && reference
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"./:@_-".contains(&b)),
                "invalid image name"
            );
            (reference.clone(), reference.clone())
        }
        Mode::Web { url, .. } => {
            let origin = web::origin(url)?;
            (origin.clone(), origin)
        }
    };
    fs::create_dir_all(&cli.out)?;
    let ctx = Context {
        rust: Default::default(),
        python: Default::default(),
        cli: &cli,
        input,
        target: cli.target.clone().unwrap_or(target),
    };
    let inventory = matches!(
        cli.command,
        Mode::Run(_) | Mode::Scan { .. } | Mode::Image { .. } | Mode::Sbom { .. }
    );
    if inventory && !sbom::existing(&ctx) {
        let path = cli.out.join("sbom.cdx.json");
        if path.try_exists()? {
            fs::remove_file(path)?;
        }
    }
    match cli.command {
        Mode::Worker(_)
        | Mode::PrepareOsvCache { .. }
        | Mode::MavenMirror { .. }
        | Mode::ScalaSyntax { .. } => unreachable!(),
        Mode::Run(_) | Mode::Scan { .. } => {
            let bom = check_source(&ctx, &mut report)?;
            if let Some(dir) = checkout {
                dir.close()?;
            }
            if report
                .changes
                .as_ref()
                .is_none_or(|c| c.full.contains(&"eol"))
            {
                sbom::lifecycle(&ctx, &mut report, bom);
            }
        }
        Mode::Sbom { .. } | Mode::Image { .. } => {
            let inventory = sbom::Inventory(None, Default::default(), Default::default());
            if !sbom::existing(&ctx) {
                check(&inventory, &ctx, &mut report);
            }
            sbom::analyze(&ctx, &mut report, 0, inventory.2.into_inner().unwrap())?;
        }
        Mode::Cloud { kind, .. } => cli.timed("cloud", || cloud::check(&ctx, kind, &mut report)),
        Mode::Verify(ref verification) => check(verification, &ctx, &mut report),
        Mode::Cluster { .. } => cli.timed("k8s", || cluster::check(&ctx, &mut report)),
        Mode::Psa {
            ref level, minor, ..
        } => cli.timed("psa", || psa::check(&ctx, level, minor, &mut report)),
        Mode::Deployed { ref sboms, .. } => {
            cli.timed("deployed", || deployed::recheck(&ctx, sboms, &mut report))?
        }
        Mode::Web { ref zap_report, .. } => {
            if let Some(path) = zap_report
                && let Ok(input) = path.canonicalize()
            {
                let out = cli.out.canonicalize()?;
                ensure!(
                    input != out.join("findings.json")
                        && input != out.join("findings.sarif")
                        && (!cli.metrics || input != out.join("metrics.prom")),
                    "choose a separate output directory for the ZAP report"
                );
            }
            check(&web::Passive(zap_report.as_deref()), &ctx, &mut report)
        }
    }
    if cli.enrich {
        cli.timed("enrichment", || enrich::apply(&ctx, &mut report));
    }
    for finding in &mut report.findings {
        if finding.issue_id.is_empty() {
            finding.issue_id = finding.issue();
        }
        finding.remediate();
    }
    cli.timed("report", || report.write(&cli.out))?;
    if let Some(monitor) = memory {
        cli.stats.lock().unwrap().memory = Some(monitor.stop());
    }
    let partial = !report.failed_scopes.is_empty();
    let changes = report.changes.is_some();
    let metrics = cli
        .metrics
        .then(|| (started.elapsed(), cli.job_metrics(&report)));
    if worker_job {
        let done = worker::Completion {
            partial,
            changes,
            restart: report.failed_scopes.contains(&ctx.scope("iac")),
            metrics,
        };
        serde_json::to_writer(std::io::stdout(), &done)?;
    } else if let Some((elapsed, stats)) = metrics {
        let status = metrics::job_status(partial, changes);
        if stats
            .publish_job(&cli.out, cli.operation(), status, elapsed)
            .is_err()
        {
            eprintln!("could not write job metrics");
        }
    }
    eprintln!(
        "{} findings, {} incomplete scopes",
        report.findings.len(),
        report.failed_scopes.len()
    );
    let unverified = matches!(cli.command, Mode::Verify(_))
        && (!report.findings.is_empty() || !report.failed_scopes.is_empty());
    let gated = cli
        .fail_on
        .is_some_and(|limit| report.findings.iter().any(|f| f.severity >= limit));
    Ok(if unverified || gated {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}
