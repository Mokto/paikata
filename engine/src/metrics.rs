use crate::{Cli, Mode, Report, Severity};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    pub bytes: u64,
    pub anonymous_bytes: u64,
}

impl Memory {
    fn sample() -> Option<Self> {
        let current = fs::read_to_string("/sys/fs/cgroup/memory.current").ok()?;
        let stat = fs::read_to_string("/sys/fs/cgroup/memory.stat").ok()?;
        Some(Self {
            bytes: current.trim().parse().ok()?,
            anonymous_bytes: stat
                .lines()
                .find_map(|line| line.strip_prefix("anon "))?
                .trim()
                .parse()
                .ok()?,
        })
    }

    fn update(self, peaks: &Mutex<Self>) {
        let mut peaks = peaks.lock().unwrap();
        peaks.bytes = peaks.bytes.max(self.bytes);
        peaks.anonymous_bytes = peaks.anonymous_bytes.max(self.anonymous_bytes);
    }
}

pub struct Monitor {
    stop: Arc<AtomicBool>,
    peaks: Arc<Mutex<Memory>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Monitor {
    pub fn start() -> Option<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let peaks = Arc::new(Mutex::new(Memory::sample()?));
        let thread = {
            let stop = stop.clone();
            let peaks = peaks.clone();
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    thread::park_timeout(Duration::from_millis(50));
                    if let Some(sample) = Memory::sample() {
                        sample.update(&peaks);
                    }
                }
            })
        };
        Some(Self {
            stop,
            peaks,
            thread: Some(thread),
        })
    }

    pub fn stop(mut self) -> Memory {
        self.halt();
        *self.peaks.lock().unwrap()
    }

    fn halt(&mut self) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        self.stop.store(true, Ordering::Relaxed);
        thread.thread().unpark();
        let _ = thread.join();
        if let Some(sample) = Memory::sample() {
            sample.update(&self.peaks);
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.halt();
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct Stats {
    stages: BTreeMap<String, Duration>,
    findings: BTreeMap<String, BTreeMap<Severity, u64>>,
    incomplete: BTreeMap<String, u64>,
    #[serde(default)]
    fallbacks: BTreeMap<String, BTreeMap<String, u64>>,
    components: Option<u64>,
    #[serde(default)]
    pub(crate) memory: Option<Memory>,
}

fn scope(raw: &str) -> &str {
    match raw.split_once(':').map(|(name, _)| name) {
        Some(
            name @ ("deps" | "license" | "malware" | "image" | "sbom" | "eol" | "remediation"
            | "reachability" | "iac" | "sast" | "secrets" | "native_screen" | "history"
            | "agent" | "k8s" | "rbac" | "deployed" | "web" | "epss" | "kev" | "provenance"),
        ) => name,
        Some(name) if name.starts_with("psa-") => "psa",
        Some(name) if name.starts_with("cloud-") => "cloud",
        _ => "other",
    }
}

impl Cli {
    pub fn timed<T>(&self, stage: &'static str, run: impl FnOnce() -> T) -> T {
        if !self.metrics {
            return run();
        }
        let start = Instant::now();
        let value = run();
        let elapsed = start.elapsed();
        let mut stats = self.stats.lock().unwrap();
        *stats.stages.entry(stage.into()).or_default() += elapsed;
        value
    }

    /// Counts a check handed to a reference tool. Both labels are fixed names, never paths or packages.
    pub fn fallback(&self, check: &'static str, reason: &'static str) {
        if self.metrics {
            let mut stats = self.stats.lock().unwrap();
            *stats
                .fallbacks
                .entry(check.into())
                .or_default()
                .entry(reason.into())
                .or_default() += 1;
        }
    }

    pub fn components(&self, inventory: &serde_json::Value) {
        if self.metrics {
            let count = inventory["components"].as_array().map_or(0, Vec::len);
            *self.stats.lock().unwrap().components.get_or_insert(0) += count as u64;
        }
    }

    pub fn operation(&self) -> &'static str {
        match &self.command {
            Mode::Run(_) => "run",
            Mode::Scan { .. } => "scan",
            Mode::Sbom { .. } => "sbom",
            Mode::Image { .. } => "image",
            Mode::Cloud { .. } => "cloud",
            Mode::Verify(_) => "verify",
            Mode::Cluster { .. } => "cluster",
            Mode::Web { .. } => "web",
            Mode::Deployed { .. } => "deployed",
            Mode::Psa { .. } => "psa",
            Mode::Worker(_)
            | Mode::PrepareOsvCache { .. }
            | Mode::MavenMirror { .. }
            | Mode::ScalaSyntax { .. } => unreachable!(),
        }
    }

    pub fn job_metrics(&self, report: &Report) -> Stats {
        let mut stats = std::mem::take(&mut *self.stats.lock().unwrap());
        for f in &report.findings {
            let counts = stats.findings.entry(scope(&f.scope).into()).or_default();
            *counts.entry(f.severity).or_default() += 1;
        }
        for failed in &report.failed_scopes {
            *stats.incomplete.entry(scope(failed).into()).or_default() += 1;
        }
        stats
    }
}

pub fn job_status(partial: bool, changes: bool) -> &'static str {
    if partial {
        "partial"
    } else if changes {
        "changes"
    } else {
        "complete"
    }
}

impl Stats {
    pub fn publish_job(
        &self,
        out: &Path,
        operation: &'static str,
        status: &'static str,
        elapsed: Duration,
    ) -> Result<()> {
        write(&out.join("metrics.prom"), |file| {
            metric(
                file,
                "paikata_job_info",
                "gauge",
                "Reported scan operation and coverage outcome.",
            )?;
            writeln!(
                file,
                "paikata_job_info{{operation=\"{operation}\",status=\"{status}\"}} 1"
            )?;
            metric(
                file,
                "paikata_job_duration_seconds",
                "gauge",
                "Elapsed scan time including report writes.",
            )?;
            writeln!(
                file,
                "paikata_job_duration_seconds {}",
                elapsed.as_secs_f64()
            )?;
            metric(
                file,
                "paikata_job_report_findings",
                "gauge",
                "Number of findings in the report, including partial results.",
            )?;
            let count: u64 = self
                .findings
                .values()
                .flat_map(|counts| counts.values())
                .sum();
            writeln!(file, "paikata_job_report_findings {count}")?;
            self.render(file, false)
        })
    }
}

fn write(path: &Path, render: impl FnOnce(&mut Vec<u8>) -> std::io::Result<()>) -> Result<()> {
    let mut data = Vec::new();
    render(&mut data)?;
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    tmp.write_all(&data)?;
    tmp.persist(path)?;
    Ok(())
}

fn metric(file: &mut impl Write, name: &str, kind: &str, help: &str) -> std::io::Result<()> {
    writeln!(file, "# HELP {name} {help}\n# TYPE {name} {kind}")
}

fn render_memory(file: &mut impl Write, prefix: &str, memory: Memory) -> std::io::Result<()> {
    let name = format!("{prefix}_memory_peak_bytes");
    metric(
        file,
        &name,
        "gauge",
        "Sampled maximum cgroup memory.current during one job, including file cache.",
    )?;
    writeln!(file, "{name} {}", memory.bytes)?;
    let name = format!("{prefix}_anonymous_memory_peak_bytes");
    metric(
        file,
        &name,
        "gauge",
        "Sampled maximum cgroup anonymous memory during one job, excluding file cache.",
    )?;
    writeln!(file, "{name} {}", memory.anonymous_bytes)
}

impl Stats {
    fn render(&self, file: &mut impl Write, worker: bool) -> std::io::Result<()> {
        let (prefix, suffix, kind) = if worker {
            ("paikata_worker", "_total", "counter")
        } else {
            ("paikata_job", "", "gauge")
        };
        let name = format!("{prefix}_stage_duration_seconds{suffix}");
        metric(
            file,
            &name,
            kind,
            "Elapsed time by stage. Concurrent stages overlap.",
        )?;
        for (stage, elapsed) in &self.stages {
            writeln!(
                file,
                "{name}{{stage=\"{stage}\"}} {}",
                elapsed.as_secs_f64()
            )?;
        }
        let name = format!("{prefix}_findings{suffix}");
        metric(
            file,
            &name,
            kind,
            "Reported finding occurrences by scope and severity.",
        )?;
        for (scope, counts) in &self.findings {
            for (severity, count) in counts {
                let severity = format!("{severity:?}").to_ascii_lowercase();
                writeln!(
                    file,
                    "{name}{{scope=\"{scope}\",severity=\"{severity}\"}} {count}"
                )?;
            }
        }
        let name = format!("{prefix}_incomplete_scopes{suffix}");
        metric(
            file,
            &name,
            kind,
            "Incomplete scope occurrences by check family.",
        )?;
        for (scope, count) in &self.incomplete {
            writeln!(file, "{name}{{scope=\"{scope}\"}} {count}")?;
        }
        let name = format!("{prefix}_reference_fallbacks{suffix}");
        metric(
            file,
            &name,
            kind,
            "Checks handed to Trivy or OSV-Scanner, by check and reason.",
        )?;
        for (check, reasons) in &self.fallbacks {
            for (reason, count) in reasons {
                writeln!(
                    file,
                    "{name}{{check=\"{check}\",reason=\"{reason}\"}} {count}"
                )?;
            }
        }
        if let Some(memory) = self.memory {
            render_memory(file, prefix, memory)?;
        }
        if let Some(count) = self.components {
            let name = format!("{prefix}_sbom_components{suffix}");
            metric(
                file,
                &name,
                kind,
                "Top-level CycloneDX component entries processed.",
            )?;
            writeln!(file, "{name} {count}")?;
        }
        Ok(())
    }
}

const LIMITS: [f64; 12] = [0.1, 0.25, 0.5, 1., 2.5, 5., 10., 30., 60., 120., 300., 600.];

#[derive(Default)]
pub struct Worker {
    jobs: BTreeMap<&'static str, u64>,
    elapsed: Duration,
    buckets: [u64; LIMITS.len()],
    stats: Stats,
}

impl Worker {
    pub fn add(&mut self, job: Stats) {
        for (stage, time) in job.stages {
            *self.stats.stages.entry(stage).or_default() += time;
        }
        for (scope, counts) in job.findings {
            let total = self.stats.findings.entry(scope).or_default();
            for (severity, n) in counts {
                *total.entry(severity).or_default() += n;
            }
        }
        for (scope, n) in job.incomplete {
            *self.stats.incomplete.entry(scope).or_default() += n;
        }
        for (check, reasons) in job.fallbacks {
            let total = self.stats.fallbacks.entry(check).or_default();
            for (reason, n) in reasons {
                *total.entry(reason).or_default() += n;
            }
        }
        if let Some(count) = job.components {
            *self.stats.components.get_or_insert(0) += count;
        }
        if let Some(memory) = job.memory {
            let peaks = self.stats.memory.get_or_insert_default();
            peaks.bytes = peaks.bytes.max(memory.bytes);
            peaks.anonymous_bytes = peaks.anonymous_bytes.max(memory.anonymous_bytes);
        }
    }

    pub fn observe(&mut self, status: &'static str, elapsed: Duration) {
        *self.jobs.entry(status).or_default() += 1;
        self.elapsed += elapsed;
        for (limit, bucket) in LIMITS.iter().zip(&mut self.buckets) {
            if elapsed.as_secs_f64() <= *limit {
                *bucket += 1;
            }
        }
    }

    pub fn publish(&self, out: &Path) -> Result<()> {
        write(&out.join("worker.prom"), |file| {
            metric(
                file,
                "paikata_worker_jobs_total",
                "counter",
                "Worker requests by outcome, including rejected requests.",
            )?;
            for status in ["complete", "changes", "partial", "failed"] {
                writeln!(
                    file,
                    "paikata_worker_jobs_total{{status=\"{status}\"}} {}",
                    self.jobs.get(status).unwrap_or(&0)
                )?;
            }
            let name = "paikata_worker_job_duration_seconds";
            metric(
                file,
                name,
                "histogram",
                "Wall time per worker request, excluding queue and worker startup.",
            )?;
            let count = self.jobs.values().sum::<u64>();
            for (limit, n) in LIMITS.iter().zip(self.buckets) {
                writeln!(file, "{name}_bucket{{le=\"{limit}\"}} {n}")?;
            }
            writeln!(file, "{name}_bucket{{le=\"+Inf\"}} {count}")?;
            writeln!(file, "{name}_sum {}", self.elapsed.as_secs_f64())?;
            writeln!(file, "{name}_count {count}")?;
            self.stats.render(file, true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_memory_is_the_maximum_across_jobs() {
        let mut worker = Worker::default();
        for (bytes, anonymous_bytes) in [(100, 60), (80, 90), (120, 70)] {
            worker.add(Stats {
                memory: Some(Memory {
                    bytes,
                    anonymous_bytes,
                }),
                ..Stats::default()
            });
        }
        assert_eq!(
            worker.stats.memory,
            Some(Memory {
                bytes: 120,
                anonymous_bytes: 90
            })
        );
    }

    #[test]
    fn worker_sums_reference_fallbacks() {
        let mut worker = Worker::default();
        for reason in ["unsupported_file", "unsupported_file", "reader_npm"] {
            let mut job = Stats::default();
            *job.fallbacks
                .entry("packages".into())
                .or_default()
                .entry(reason.into())
                .or_default() += 1;
            worker.add(serde_json::from_value(serde_json::to_value(job).unwrap()).unwrap());
        }
        let mut text = Vec::new();
        worker.stats.render(&mut text, true).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains(
            "paikata_worker_reference_fallbacks_total{check=\"packages\",reason=\"unsupported_file\"} 2\n"
        ));
        assert!(text.contains(
            "paikata_worker_reference_fallbacks_total{check=\"packages\",reason=\"reader_npm\"} 1\n"
        ));
    }

    #[test]
    fn job_snapshot_includes_report_and_memory() {
        let dir = tempfile::tempdir().unwrap();
        let stats = Stats {
            findings: BTreeMap::from([("deps".into(), BTreeMap::from([(Severity::High, 3)]))]),
            memory: Some(Memory {
                bytes: 1234,
                anonymous_bytes: 987,
            }),
            ..Stats::default()
        };
        stats
            .publish_job(dir.path(), "run", "complete", Duration::from_millis(1500))
            .unwrap();
        let text = fs::read_to_string(dir.path().join("metrics.prom")).unwrap();
        assert!(text.contains("paikata_job_duration_seconds 1.5\n"));
        assert!(text.contains("paikata_job_report_findings 3\n"));
        assert!(text.contains("paikata_job_memory_peak_bytes 1234\n"));
        assert!(text.contains("paikata_job_anonymous_memory_peak_bytes 987\n"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn monitor_stops_and_reports_cgroup_memory() {
        let Some(monitor) = Monitor::start() else {
            return;
        };
        let memory = monitor.stop();
        assert!(memory.bytes > 0);
        assert!(memory.anonymous_bytes <= memory.bytes);
    }
}
