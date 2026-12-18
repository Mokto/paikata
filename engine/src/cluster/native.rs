use super::{fail_both, iac};
use crate::{Context, Finding, Reason, Report, deps, evidence, report::required, tool};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufWriter, Write},
    path::Path,
    time::{Duration, Instant},
};
use ureq::{
    Agent,
    http::Uri,
    tls::{ClientCert, PemItem, PrivateKey, TlsConfig, parse_pem},
};

// Only the stable list endpoints used by Trivy 0.77 with images and node collection off.
// Neither discovery payloads nor continuation tokens may select a request path.
const RESOURCES: &[(&str, &[(&str, &str)])] = &[
    (
        "v1",
        &[
            ("pods", "Pod"),
            ("replicationcontrollers", "ReplicationController"),
            ("services", "Service"),
            ("serviceaccounts", "ServiceAccount"),
            ("configmaps", "ConfigMap"),
            ("resourcequotas", "ResourceQuota"),
            ("limitranges", "LimitRange"),
            ("nodes", "Node"),
        ],
    ),
    (
        "apps/v1",
        &[
            ("deployments", "Deployment"),
            ("replicasets", "ReplicaSet"),
            ("statefulsets", "StatefulSet"),
            ("daemonsets", "DaemonSet"),
        ],
    ),
    ("batch/v1", &[("cronjobs", "CronJob"), ("jobs", "Job")]),
    (
        "networking.k8s.io/v1",
        &[
            ("ingresses", "Ingress"),
            ("networkpolicies", "NetworkPolicy"),
        ],
    ),
    (
        "rbac.authorization.k8s.io/v1",
        &[
            ("roles", "Role"),
            ("rolebindings", "RoleBinding"),
            ("clusterroles", "ClusterRole"),
            ("clusterrolebindings", "ClusterRoleBinding"),
        ],
    ),
];

pub(super) struct Client {
    agent: Agent,
    server: String,
    auth: Option<String>,
    deadline: Instant,
    remaining: u64,
    rules: Value,
}

fn selected<'a>(config: &'a Value, key: &str, name: &str) -> Option<&'a Value> {
    let mut entries = config[key].as_array()?.iter().filter(|v| v["name"] == name);
    let entry = entries.next()?;
    entries.next().is_none().then_some(entry)
}

fn certificates(encoded: &Value) -> Option<Vec<ureq::tls::Certificate<'static>>> {
    let pem = STANDARD.decode(encoded.as_str()?).ok()?;
    let mut chain = Vec::new();
    for item in parse_pem(&pem) {
        let PemItem::Certificate(cert) = item.ok()? else {
            return None;
        };
        chain.push(cert);
    }
    (!chain.is_empty()).then_some(chain)
}

impl Client {
    pub(super) fn configured(ctx: &Context) -> Option<Self> {
        let rules = iac::policies()?;
        let config = evidence(Path::new(&ctx.input), 1024 * 1024).ok()?;
        let mut options = serde_saphyr::Options::default();
        options.with_snippet = false;
        options.merge_keys = serde_saphyr::MergeKeyPolicy::Error;
        options.reject_unsupported_tags = true;
        let mut budget = serde_saphyr::Budget::default();
        budget.max_aliases = 0;
        options.budget = Some(budget);
        let config = serde_saphyr::from_slice_with_options(&config, options).ok()?;
        Self::new(&config, rules, ctx.cli.timeout)
    }

    fn new(config: &Value, rules: Value, seconds: u64) -> Option<Self> {
        if config["kind"] != "Config" || config["apiVersion"] != "v1" {
            return None;
        }
        let context = &selected(
            config,
            "contexts",
            required(config, "current-context").ok()?,
        )?["context"];
        let cluster = &selected(config, "clusters", required(context, "cluster").ok()?)?["cluster"];
        let user = &selected(config, "users", required(context, "user").ok()?)?["user"];
        if !cluster
            .as_object()?
            .keys()
            .all(|k| matches!(k.as_str(), "server" | "certificate-authority-data"))
            || !user.as_object()?.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "token" | "client-certificate-data" | "client-key-data"
                )
            })
        {
            return None;
        }
        let server = required(cluster, "server").ok()?.trim_end_matches('/');
        let uri = server.parse::<Uri>().ok()?;
        if server.contains(['#', '@', '?', '\\']) || uri.path() != "/" || uri.authority().is_none()
        {
            return None;
        }
        let mut tls = TlsConfig::builder();
        let auth = match uri.scheme_str()? {
            "http"
                if matches!(uri.host()?, "127.0.0.1" | "[::1]") && user.as_object()?.is_empty() =>
            {
                None
            }
            "https" => {
                if ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
                    .iter()
                    .any(|key| std::env::var_os(key).is_some())
                {
                    return None;
                }
                tls = tls.root_certs(certificates(&cluster["certificate-authority-data"])?.into());
                if user.get("token").is_some() {
                    if user.as_object()?.len() != 1 {
                        return None;
                    }
                    let token = required(user, "token").ok()?;
                    if !token.bytes().all(|c| c.is_ascii_graphic()) {
                        return None;
                    }
                    Some(format!("Bearer {token}"))
                } else {
                    let chain = certificates(&user["client-certificate-data"])?;
                    let key = STANDARD.decode(user["client-key-data"].as_str()?).ok()?;
                    let cert = ClientCert::new_with_certs(&chain, PrivateKey::from_pem(&key).ok()?);
                    tls = tls.client_cert(Some(cert));
                    None
                }
            }
            _ => return None,
        };
        let agent = Agent::config_builder()
            .tls_config(tls.build())
            .proxy(None)
            .max_redirects(0)
            .build()
            .into();
        Some(Self {
            agent,
            server: server.into(),
            auth,
            rules,
            deadline: Instant::now().checked_add(Duration::from_secs(seconds))?,
            remaining: 128 << 20,
        })
    }

    fn get(&mut self, path: &str, token: Option<&str>) -> Result<Value> {
        let left = self
            .deadline
            .checked_duration_since(Instant::now())
            .ok_or(Reason::Timeout)?;
        ensure!(self.remaining > 0, Reason::ResourceLimit);
        let mut request = self.agent.get(format!("{}{path}", self.server));
        if let Some(token) = token {
            request = request.query("limit", "250");
            if !token.is_empty() {
                request = request.query("continue", token);
            }
        }
        if let Some(auth) = &self.auth {
            request = request.header("Authorization", auth);
        }
        let mut response = request
            .config()
            .timeout_global(Some(left))
            .build()
            .call()
            .map_err(|e| match e {
                ureq::Error::Timeout(_) => Reason::Timeout,
                _ => Reason::ExtractionFailed,
            })?;
        ensure!(response.status() == 200, Reason::ExtractionFailed);
        let bytes = response
            .body_mut()
            .with_config()
            .limit(self.remaining.min(16 << 20))
            .read_to_vec()?;
        self.remaining -= bytes.len() as u64;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn list(
        &mut self,
        version: &str,
        plural: &str,
        kind: &str,
        inventory: &mut Inventory,
    ) -> Result<()> {
        let prefix = if version == "v1" { "api" } else { "apis" };
        let path = format!("/{prefix}/{version}/{plural}");
        let mut token = String::new();
        let mut complete = true;
        let mut seen = BTreeSet::new();
        for _ in 0..256 {
            let mut page = self.get(&path, Some(&token))?;
            let typed = page["kind"] == format!("{kind}List") && page["apiVersion"] == version;
            ensure!(typed || (page["kind"] == "List" && page["apiVersion"] == "v1"));
            let items = page["items"]
                .as_array_mut()
                .ok_or(Reason::ExtractionFailed)?;
            for doc in items {
                ensure!(Instant::now() < self.deadline, Reason::Timeout);
                if typed && let Some(map) = doc.as_object_mut() {
                    map.entry("kind").or_insert_with(|| kind.into());
                    map.entry("apiVersion").or_insert_with(|| version.into());
                }
                if doc["kind"] != kind || doc["apiVersion"] != version {
                    complete = false;
                    continue;
                }
                if let Err(error) = inventory.add(doc, kind) {
                    if error.downcast_ref::<Reason>() == Some(&Reason::ResourceLimit) {
                        return Err(error);
                    }
                    complete = false;
                }
            }
            let meta = &page["metadata"];
            ensure!(meta.is_null() || meta.is_object());
            token = match meta.get("continue") {
                None => String::new(),
                Some(t) => t.as_str().ok_or(Reason::ExtractionFailed)?.into(),
            };
            if token.is_empty() {
                ensure!(
                    complete
                        && (meta["remainingItemCount"].is_null()
                            || meta["remainingItemCount"] == 0)
                );
                return Ok(());
            }
            ensure!(token.len() <= 8192 && seen.insert(token.clone()));
        }
        Err(Reason::ResourceLimit.into())
    }

    pub(super) fn scan(mut self, ctx: &Context, report: &mut Report) {
        let version = self.get("/version", None).and_then(|data| {
            let git = required(&data, "gitVersion")?;
            ensure!(git.len() <= 256);
            let version = semver::Version::parse(git.strip_prefix('v').unwrap_or(git))?;
            ensure!(version.major == 1);
            Ok(version)
        });
        if let Err(error) = &version {
            fail_both(
                ctx,
                report,
                error
                    .downcast_ref::<Reason>()
                    .copied()
                    .unwrap_or(Reason::ExtractionFailed),
            );
        }
        let rules = self.rules.take();
        let mut inventory = Inventory {
            ctx,
            rules,
            version: version.ok(),
            rows: BTreeMap::new(),
            pending: Vec::new(),
            dir: None,
            count: 0,
            scratch: 128 << 20,
        };
        for &(version, resources) in RESOURCES {
            for &(plural, kind) in resources {
                if let Err(error) = self.list(version, plural, kind, &mut inventory) {
                    let category = super::category(kind);
                    let reason = error
                        .downcast_ref::<Reason>()
                        .copied()
                        .unwrap_or(Reason::ExtractionFailed);
                    report.fail(ctx.scope(category), reason);
                }
            }
        }
        if let Err(error) = inventory.finish(self.deadline) {
            report.fail(ctx.scope("k8s"), Reason::classify(&error));
        }
        if inventory.rows.is_empty() && report.failed_scopes.is_empty() {
            fail_both(ctx, report, Reason::ExtractionFailed);
        }
        report.findings.extend(iac::distinct(
            inventory.rows.into_values().flatten().collect(),
        ));
    }
}

struct Inventory<'a> {
    ctx: &'a Context<'a>,
    rules: Value,
    version: Option<semver::Version>,
    rows: BTreeMap<String, Vec<Finding>>,
    pending: Vec<(String, String)>,
    dir: Option<tempfile::TempDir>,
    count: usize,
    scratch: u64,
}

impl Inventory<'_> {
    fn add(&mut self, doc: &mut Value, kind: &str) -> Result<()> {
        doc.get_mut("metadata")
            .and_then(Value::as_object_mut)
            .ok_or(Reason::ExtractionFailed)?
            .remove("managedFields");
        let meta = &doc["metadata"];
        if kind == "Node" {
            if !deps::list(&doc["status"], "conditions")?
                .iter()
                .any(|c| c["type"] == "Ready" && c["status"] == "True")
            {
                return Ok(());
            }
        } else if deps::list(meta, "ownerReferences")?.iter().any(|owner| {
            matches!(
                owner["kind"].as_str(),
                Some(
                    "ReplicaSet"
                        | "ReplicationController"
                        | "StatefulSet"
                        | "Deployment"
                        | "CronJob"
                        | "DaemonSet"
                        | "Job"
                )
            )
        }) {
            return Ok(());
        }
        let name = required(meta, "name")?;
        let ns = match kind {
            "ClusterRole" | "ClusterRoleBinding" | "Node" => {
                ensure!(meta.get("namespace").is_none_or(|ns| ns == ""));
                ""
            }
            _ => required(meta, "namespace")?,
        };
        ensure!(name.len() <= 253 && ns.len() <= 63 && !name.contains('/') && !ns.contains('/'));
        // Trivy orders reports by the temporary manifest filename, not by list response order.
        let key = format!("{ns}-{kind}-{name}-");
        ensure!(self.rows.len() < 32_768, Reason::ResourceLimit);
        ensure!(!self.rows.contains_key(&key));
        let category = super::category(kind);
        let target = format!("{}/{kind}/{name}", if ns.is_empty() { "_" } else { ns });
        match kind {
            "LimitRange" => {
                k8s_openapi::api::core::v1::LimitRangeSpec::deserialize(&doc["spec"])?;
            }
            "ResourceQuota" => {
                k8s_openapi::api::core::v1::ResourceQuotaSpec::deserialize(&doc["spec"])?;
            }
            "NetworkPolicy" => {
                k8s_openapi::api::networking::v1::NetworkPolicySpec::deserialize(&doc["spec"])?;
            }
            "Ingress" => {
                k8s_openapi::api::networking::v1::Ingress::deserialize(&*doc)?;
            }
            _ => {}
        }
        let rows = match iac::live(
            self.ctx,
            doc,
            &self.rules,
            category,
            &target,
            self.version.as_ref(),
        ) {
            Ok(rows) => rows,
            Err(error) if category == "rbac" => return Err(error),
            Err(_) => {
                let dir = match &self.dir {
                    Some(dir) => dir,
                    None => self.dir.insert(tempfile::tempdir()?),
                };
                let path = dir.path().join(format!("{}.yaml", self.pending.len()));
                ensure!(self.scratch > 0, Reason::ResourceLimit);
                let mut file = BufWriter::new(fs::File::create_new(path)?);
                serde_json::to_writer_pretty(&mut file, &doc)?;
                file.flush()?;
                let size = file.get_ref().metadata()?.len();
                self.scratch = self.scratch.saturating_sub(size);
                ensure!(self.scratch > 0, Reason::ResourceLimit);
                self.pending.push((key.clone(), target));
                Vec::new()
            }
        };
        self.count += rows.len();
        ensure!(self.count <= 250_000, Reason::ResourceLimit);
        self.rows.insert(key, rows);
        Ok(())
    }

    fn finish(&mut self, deadline: Instant) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let dir = self.dir.as_ref().ok_or(Reason::ExtractionFailed)?;
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Reason::Timeout)?;
        let mut cmd = deps::trivy(self.ctx, "config");
        if let Some(version) = &self.version {
            cmd.arg("--k8s-version").arg(version.to_string());
        }
        cmd.args([
            "--misconfig-scanners",
            "kubernetes",
            "--format",
            "json",
            "--skip-check-update",
            "--cache-backend",
            "memory",
        ])
        .arg(dir.path());
        let data = tool::json(&mut cmd, left.as_secs().max(1), &[0])?;
        let mut seen = BTreeSet::new();
        for row in deps::results(&data)? {
            let index: usize = required(row, "Target")?
                .strip_suffix(".yaml")
                .ok_or(Reason::ExtractionFailed)?
                .parse()?;
            let (key, target) = self.pending.get(index).ok_or(Reason::ExtractionFailed)?;
            ensure!(seen.insert(index));
            let findings = iac::checks(self.ctx, row, "k8s", target)?;
            self.count += findings.len();
            ensure!(self.count <= 250_000, Reason::ResourceLimit);
            self.rows.insert(key.clone(), findings);
        }
        ensure!(seen.len() == self.pending.len(), Reason::ExtractionFailed);
        Ok(())
    }
}
