mod cluster;
mod deps;
mod enrich;
mod eol;
mod history;
mod iac;
mod malware;
mod report;
mod sast;
mod sbom;
mod secrets;
mod tool;
mod web;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use report::{Finding, Report, Severity};
use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(version, about = "Run local security checks and export findings")]
struct Cli {
    #[command(subcommand)]
    command: Mode,
    #[arg(long, global = true, default_value = "wip-sec-results")]
    out: PathBuf,
    #[arg(long, global = true, default_value_t = 600)]
    timeout: u64,
    #[arg(long, global = true, ignore_case = true)]
    fail_on: Option<Severity>,
    #[arg(long, global = true)]
    ignore_unfixed: bool,
    #[arg(long, global = true)]
    offline: bool,
    #[arg(long, global = true, conflicts_with = "offline")]
    enrich: bool,
}

#[derive(Subcommand)]
enum Mode {
    Scan {
        path: PathBuf,
    },
    Image {
        reference: String,
        #[arg(long)]
        archive: bool,
    },
    Cluster {
        #[arg(long, env = "KUBECONFIG")]
        kubeconfig: PathBuf,
    },
    Web {
        url: String,
    },
    /// Generate from a directory or recheck an existing CycloneDX file.
    Sbom {
        path: PathBuf,
    },
}

struct Context<'a> {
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
    fn run(&self, ctx: &Context) -> Result<Vec<Finding>>;
}

fn check(analysis: &dyn Analysis, ctx: &Context, report: &mut Report) {
    match analysis.run(ctx) {
        Ok(items) => report.findings.extend(items),
        Err(_) => {
            eprintln!("{}: incomplete", analysis.name());
            report
                .failed_scopes
                .extend(analysis.prefixes().iter().map(|p| ctx.scope(p)));
        }
    }
}

#[cfg(test)]
fn fixture() -> Context<'static> {
    Context {
        cli: Box::leak(Box::new(Cli::parse_from(["wip-sec", "scan", "/data/repo"]))),
        input: "/data/repo".into(),
        target: "repo".into(),
    }
}

fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    let (input, target) = match &cli.command {
        Mode::Scan { path } | Mode::Sbom { path } | Mode::Cluster { kubeconfig: path } => {
            let path = path.canonicalize()?;
            match cli.command {
                Mode::Scan { .. } => ensure!(path.is_dir(), "expected a source directory"),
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
                    && reference
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"./:@_-".contains(&b)),
                "invalid image name"
            );
            (reference.clone(), reference.clone())
        }
        Mode::Web { url } => {
            let origin = web::origin(url)?;
            (origin.clone(), origin)
        }
    };
    fs::create_dir_all(&cli.out)?;
    let ctx = Context {
        cli: &cli,
        input,
        target,
    };
    let mut report = Report::new();
    if matches!(
        cli.command,
        Mode::Scan { .. } | Mode::Image { .. } | Mode::Sbom { .. }
    ) && !sbom::existing(&ctx)
    {
        let path = cli.out.join("sbom.cdx.json");
        if path.try_exists()? {
            fs::remove_file(path)?;
        }
    }
    let checks: &[&dyn Analysis] = match cli.command {
        Mode::Scan { .. } => &[
            &deps::Dependencies,
            &secrets::Tree,
            &history::History,
            &sast::Sast,
            &malware::Malware,
            &iac::Iac,
            &sbom::Inventory,
        ],
        Mode::Sbom { .. } if sbom::existing(&ctx) => &[&sbom::Recheck],
        Mode::Sbom { .. } => &[&sbom::Inventory],
        Mode::Image { .. } => &[&sbom::Inventory, &sbom::Recheck],
        Mode::Cluster { .. } => &[&cluster::Cluster],
        Mode::Web { .. } => &[&web::Passive],
    };
    for analysis in checks {
        check(*analysis, &ctx, &mut report)
    }
    if matches!(
        cli.command,
        Mode::Scan { .. } | Mode::Image { .. } | Mode::Sbom { .. }
    ) {
        check(&eol::Lifecycle, &ctx, &mut report);
    }
    if cli.enrich {
        enrich::apply(&ctx, &mut report);
    }
    report.write(&cli.out)?;
    eprintln!(
        "{} findings, {} incomplete scopes",
        report.findings.len(),
        report.failed_scopes.len()
    );
    Ok(
        if cli
            .fail_on
            .is_some_and(|limit| report.findings.iter().any(|f| f.severity >= limit))
        {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        },
    )
}
