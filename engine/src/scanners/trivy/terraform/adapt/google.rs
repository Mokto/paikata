use super::*;

pub(super) fn adapt(m: &Modules) -> J {
    json!({
        "bigquery": {"datasets": datasets(m)},
        "compute": compute(m),
        "dns": {"managedzones": zones(m)},
        "gke": {"clusters": clusters(m)},
        "kms": {"keyrings": key_rings(m)},
        "iam": iam(m),
        "sql": {"instances": sql(m)},
        "storage": {"buckets": buckets(m)},
    })
}

fn datasets(m: &Modules) -> J {
    list(
        m.resources("google_bigquery_dataset")
            .map(|b| {
                let grants: Vec<J> = b
                    .blocks("access")
                    .map(|a| {
                        Meta::of(a).obj([
                            ("role", string(a, "role", "")),
                            ("domain", string(a, "domain", "")),
                            ("specialgroup", string(a, "special_group", "")),
                        ])
                    })
                    .collect();
                Meta::of(b).obj([
                    ("id", string(b, "dataset_id", "")),
                    ("accessgrants", list(grants)),
                ])
            })
            .collect(),
    )
}

fn zones(m: &Modules) -> J {
    list(
        m.resources("google_dns_managed_zone")
            .map(|b| {
                let dnssec = match b.block("dnssec_config") {
                    None => Meta::of(b).obj([("enabled", Meta::of(b).val(false))]),
                    Some(d) => {
                        let Some(state) = d.attr("state") else {
                            unsure();
                            return J::Null;
                        };
                        let specs: Vec<J> = d
                            .blocks("default_key_specs")
                            .map(|k| {
                                Meta::of(k).obj([
                                    ("algorithm", string(k, "algorithm", "")),
                                    ("keytype", string(k, "key_type", "")),
                                ])
                            })
                            .collect();
                        Meta::of(d).obj([
                            (
                                "enabled",
                                Meta::attr(d, state).val(equals(d, "state", "on")),
                            ),
                            ("defaultkeyspecs", list(specs)),
                        ])
                    }
                };
                Meta::of(b).obj([
                    ("dnssec", dnssec),
                    ("visibility", string(b, "visibility", "public")),
                ])
            })
            .collect(),
    )
}

fn key_rings(m: &Modules) -> J {
    let mut out = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for b in one.resources("google_kms_key_ring") {
            let keys: Vec<J> = one
                .referencing(b, "google_kms_crypto_key", "key_ring")
                .into_iter()
                .map(|k| {
                    let mut period = Meta::of(k).val(-1);
                    if let Some(a) = k.attr("rotation_period")
                        && let Some(Value::String(s)) = resolved(k, a)
                        && let Some(n) = s.strip_suffix('s').and_then(|n| n.parse::<i64>().ok())
                    {
                        period = Meta::attr(k, a).val(n);
                    }
                    Meta::of(k).obj([("rotationperiodseconds", period)])
                })
                .collect();
            out.push(Meta::of(b).obj([("keys", list(keys))]));
        }
    }
    list(out)
}

/// `iacTypes.BoolFromCtyValue`.
fn cty_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.to_lowercase().as_str() {
            "true" | "yes" | "y" | "1" | "on" => Some(true),
            "false" | "no" | "n" | "0" | "off" => Some(false),
            _ => None,
        },
        Value::Number(n) => match n.get().trunc() {
            1.0 => Some(true),
            0.0 => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// `Attribute.MapValue`.
fn map_value(b: &Block, a: &Attr, key: &str) -> Option<Value> {
    match resolved(b, a)? {
        Value::Map(_, mut m) | Value::Object(mut m) => m.remove(key),
        _ => None,
    }
}

fn metadata_flag(b: &Block, a: &Attr, key: &str) -> J {
    let meta = Meta::attr(b, a);
    match map_value(b, a, key).and_then(|v| cty_bool(&v)) {
        Some(v) => meta.val(v),
        None => meta.val(false),
    }
}

fn disk(d: &Block, name_attr: &str, raw: &str, kms: &str) -> J {
    let raw_key = match d.attr(raw) {
        None => Meta::of(d).val(""),
        Some(a) => match resolved(d, a) {
            Some(Value::String(s)) => Meta::attr(d, a).val(s),
            _ => Meta::attr(d, a).unresolved().val(""),
        },
    };
    Meta::of(d).obj([
        ("name", string(d, name_attr, "")),
        (
            "encryption",
            Meta::of(d).obj([("rawkey", raw_key), ("kmskeylink", string(d, kms, ""))]),
        ),
    ])
}

fn port_ranges(b: &Block, rule: &Block) -> Vec<J> {
    let Some(a) = rule.attr("ports") else {
        let rm = Meta::of(rule);
        return vec![rm.obj([("start", rm.val(0)), ("end", rm.val(65535))])];
    };
    let raw = strings_of(rule, a);
    if raw.is_empty() {
        let rm = Meta::of(rule);
        return vec![rm.obj([("start", rm.val(0)), ("end", rm.val(65535))])];
    }
    let am = Meta::attr(rule, a);
    let _ = b;
    raw.iter()
        .filter_map(|v| {
            let input = v["value"].as_str().unwrap_or_default().trim().to_string();
            let range = |x: i64, y: i64| {
                (x != -1 && y != -1).then(|| am.obj([("start", am.val(x)), ("end", am.val(y))]))
            };
            match input.split_once('-') {
                Some((x, y)) => range(x.trim().parse().ok()?, y.trim().parse().ok()?),
                None => {
                    let n = input.parse().ok()?;
                    range(n, n)
                }
            }
        })
        .collect()
}

fn firewall(f: &Block) -> J {
    let fm = Meta::of(f);
    let egress_dir = f.attr("direction").is_some_and(
        |a| matches!(resolved(f, a), Some(Value::String(s)) if s.eq_ignore_ascii_case("EGRESS")),
    );
    let enforced = match f.attr("disabled") {
        None => fm.val(true),
        Some(a) => Meta::attr(f, a).val(!resolved(f, a).is_some_and(|v| is_true(&v))),
    };
    let (mut ingress, mut egress) = (Vec::new(), Vec::new());
    for (kind, allow) in [("allow", true), ("deny", false)] {
        for r in f.blocks(kind) {
            let rule = fm.obj([
                ("enforced", enforced.clone()),
                ("isallow", Meta::of(r).val(allow)),
                ("protocol", string(r, "protocol", "tcp")),
                ("ports", list(port_ranges(f, r))),
            ]);
            let (field, attr) = if egress_dir {
                ("destinationranges", "destination_ranges")
            } else {
                ("sourceranges", "source_ranges")
            };
            let mut ranges = strings(f, attr);
            if ranges.is_empty() {
                ranges.push(fm.val("0.0.0.0/0"));
            }
            let entry = fm.obj([("firewallrule", rule), (field, J::Array(ranges))]);
            if egress_dir {
                egress.push(entry)
            } else {
                ingress.push(entry)
            }
        }
    }
    fm.obj([
        ("name", string(f, "name", "")),
        ("ingressrules", list(ingress)),
        ("egressrules", list(egress)),
        ("sourcetags", list(strings(f, "source_tags"))),
        ("targettags", list(strings(f, "target_tags"))),
    ])
}

fn compute(m: &Modules) -> J {
    let disks: Vec<J> = m
        .resources("google_compute_disk")
        .map(|b| {
            let meta = Meta::of(b);
            let encryption = match b.block("disk_encryption_key") {
                Some(e) => {
                    let mut kms = string(e, "kms_key_self_link", "");
                    if let Some(a) = e.attr("kms_key_self_link")
                        && is_reference_to(a, "google_kms_crypto_key")
                        && let Some(k) = m.referenced(a, e)
                    {
                        kms = Meta::attr(e, a).val(full_name(k));
                    }
                    let raw = match e.attr("raw_key") {
                        None => Meta::of(e).val(""),
                        Some(a) => match resolved(e, a) {
                            Some(Value::String(s)) => Meta::attr(e, a).val(s),
                            _ => Meta::attr(e, a).unresolved().val(""),
                        },
                    };
                    Meta::of(e).obj([("rawkey", raw), ("kmskeylink", kms)])
                }
                None => meta.obj([("rawkey", meta.val("")), ("kmskeylink", meta.val(""))]),
            };
            meta.obj([("name", string(b, "name", "")), ("encryption", encryption)])
        })
        .collect();
    let instances: Vec<J> = m
        .resources("google_compute_instance")
        .map(|b| {
            let meta = Meta::of(b);
            let nics: Vec<J> = b
                .blocks("network_interface")
                .map(|n| {
                    let nm = Meta::of(n);
                    let public = n
                        .block("access_config")
                        .map_or_else(|| nm.val(false), |a| Meta::of(a).val(true));
                    nm.obj([("haspublicip", public), ("natip", nm.val(""))])
                })
                .collect();
            let shielded = match b.block("shielded_instance_config") {
                Some(s) => Meta::of(s).obj([
                    ("securebootenabled", boolean(s, "enable_secure_boot", false)),
                    (
                        "integritymonitoringenabled",
                        boolean(s, "enable_integrity_monitoring", true),
                    ),
                    ("vtpmenabled", boolean(s, "enable_vtpm", true)),
                ]),
                None => meta.obj([
                    ("securebootenabled", meta.val(false)),
                    ("integritymonitoringenabled", meta.val(false)),
                    ("vtpmenabled", meta.val(false)),
                ]),
            };
            let (mut oslogin, mut ssh, mut serial) =
                (meta.val(true), meta.val(false), meta.val(false));
            if let Some(a) = b.attr("metadata") {
                oslogin = metadata_flag(b, a, "enable-oslogin");
                ssh = metadata_flag(b, a, "block-project-ssh-keys");
                serial = metadata_flag(b, a, "serial-port-enable");
            }
            let mut account = meta.obj([("email", meta.val("")), ("isdefault", meta.val(false))]);
            if let Some(sa) = b.block("service_account") {
                let mut email = string(sa, "email", "");
                let resolvable = email["unresolvable"] != true;
                let text = email["value"].as_str().unwrap_or_default().to_string();
                let mut default = meta.val(false);
                if resolvable
                    && (text.is_empty() || text.ends_with("-compute@developer.gserviceaccount.com"))
                {
                    default = Meta::of(sa).val(true);
                }
                if let Some(a) = sa.attr("email")
                    && is_reference_to(a, "google_service_account")
                    && let Some(acc) = m.referenced(a, b)
                {
                    default = Meta::of(sa).val(false);
                    email = string(acc, "email", "");
                }
                account = meta.obj([
                    ("email", email),
                    ("isdefault", default),
                    (
                        "scopes",
                        if sa.attr("scopes").is_some() {
                            list(strings(sa, "scopes"))
                        } else {
                            J::Null
                        },
                    ),
                ]);
            }
            meta.obj([
                ("name", string(b, "name", "")),
                ("networkinterfaces", list(nics)),
                ("shieldedvm", shielded),
                ("serviceaccount", account),
                ("canipforward", boolean(b, "can_ip_forward", false)),
                ("osloginenabled", oslogin),
                ("enableprojectsshkeyblocking", ssh),
                ("enableserialport", serial),
                (
                    "bootdisks",
                    list(
                        b.blocks("boot_disk")
                            .map(|d| {
                                disk(
                                    d,
                                    "device_name",
                                    "disk_encryption_key_raw",
                                    "kms_key_self_link",
                                )
                            })
                            .collect(),
                    ),
                ),
                (
                    "attacheddisks",
                    list(
                        b.blocks("attached_disk")
                            .map(|d| {
                                disk(
                                    d,
                                    "device_name",
                                    "disk_encryption_key_raw",
                                    "kms_key_self_link",
                                )
                            })
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();
    let none = Meta::none();
    let mut project = none.obj([("enableoslogin", none.clone().unresolved().val(false))]);
    for b in m.resources("google_compute_project_metadata") {
        let flag = match b.attr("metadata") {
            Some(a) => metadata_flag(b, a, "enable-oslogin"),
            None => project["enableoslogin"].clone(),
        };
        project = Meta::of(b).obj([("enableoslogin", flag)]);
    }
    let mut networks: Vec<(String, J)> = m
        .resources("google_compute_network")
        .map(|b| (b.id.clone(), Meta::of(b).obj([])))
        .collect();
    let mut placeholders = Vec::new();
    for s in m.resources("google_compute_subnetwork") {
        let sm = Meta::of(s);
        let logs = s
            .block("log_config")
            .map_or_else(|| sm.val(false), |l| Meta::of(l).val(true));
        let subnet = sm.obj([
            ("name", string(s, "name", "")),
            ("purpose", string(s, "purpose", "PRIVATE_RFC_1918")),
            ("enableflowlogs", logs),
            (
                "privateipgoogleaccess",
                boolean(s, "private_ip_google_access", false),
            ),
        ]);
        if let Some(n) = s.attr("network").and_then(|a| m.referenced(a, s))
            && let Some((_, net)) = networks.iter_mut().find(|(id, _)| *id == n.id)
        {
            match net.get_mut("subnetworks").and_then(J::as_array_mut) {
                Some(list) => list.push(subnet),
                None => net["subnetworks"] = json!([subnet]),
            }
            continue;
        }
        placeholders.push(none.obj([("subnetworks", json!([subnet]))]));
    }
    for f in m.resources("google_compute_firewall") {
        let fw = firewall(f);
        if let Some(n) = f.attr("network").and_then(|a| m.referenced(a, f))
            && let Some((_, net)) = networks.iter_mut().find(|(id, _)| *id == n.id)
        {
            net["firewall"] = fw;
            continue;
        }
        placeholders.push(none.obj([("firewall", fw)]));
    }
    placeholders.extend(networks.into_iter().map(|(_, n)| n));
    let policies: Vec<J> = m
        .resources("google_compute_ssl_policy")
        .map(|b| {
            Meta::of(b).obj([
                ("name", string(b, "name", "")),
                ("profile", string(b, "profile", "")),
                ("minimumtlsversion", string(b, "min_tls_version", "TLS_1_0")),
            ])
        })
        .collect();
    json!({
        "disks": list(disks),
        "networks": list(placeholders),
        "sslpolicies": list(policies),
        "projectmetadata": project,
        "instances": list(instances),
    })
}

fn node_config(b: &Block) -> J {
    let meta = Meta::of(b);
    let mut legacy = meta.val(true);
    if let Some(a) = b.attr("metadata")
        && let Some(v) = map_value(b, a, "disable-legacy-endpoints").and_then(|v| cty_bool(&v))
    {
        legacy = Meta::attr(b, a).val(!v);
    }
    let workload = match b.block("workload_metadata_config") {
        Some(w) => {
            let a = w.attr("node_metadata").or_else(|| w.attr("mode"));
            Meta::of(w).obj([("nodemetadata", string_of(w, a, w, "UNSPECIFIED"))])
        }
        None => meta.obj([("nodemetadata", meta.val("UNSPECIFIED"))]),
    };
    meta.obj([
        ("imagetype", string(b, "image_type", "")),
        ("workloadmetadataconfig", workload),
        ("serviceaccount", string(b, "service_account", "")),
        ("enablelegacyendpoints", legacy),
    ])
}

fn default_node_config(meta: &Meta, legacy: bool) -> J {
    meta.obj([
        ("imagetype", meta.val("")),
        (
            "workloadmetadataconfig",
            meta.obj([("nodemetadata", meta.val(""))]),
        ),
        ("serviceaccount", meta.val("")),
        ("enablelegacyendpoints", meta.val(legacy)),
    ])
}

fn management(parent: &Block) -> J {
    match parent.block("management") {
        Some(b) => Meta::of(b).obj([
            ("enableautorepair", boolean(b, "auto_repair", false)),
            ("enableautoupgrade", boolean(b, "auto_upgrade", false)),
        ]),
        None => Meta::of(parent).obj([
            ("enableautorepair", Meta::of(parent).val(false)),
            ("enableautoupgrade", Meta::of(parent).val(false)),
        ]),
    }
}

fn clusters(m: &Modules) -> J {
    let mut clusters: Vec<(String, J)> = Vec::new();
    for b in m.resources("google_container_cluster") {
        let meta = Meta::of(b);
        let enabled = |name: &str, field: &'static str, block: Option<&Block>| match block {
            Some(x) => Meta::of(x).obj([(field, boolean(x, name, false))]),
            None => meta.obj([(field, meta.val(false))]),
        };
        let alloc = match b.block("ip_allocation_policy") {
            Some(a) => Meta::of(a).obj([("enabled", Meta::of(a).val(true))]),
            None => meta.obj([("enabled", meta.val(false))]),
        };
        let networks_blocks: Vec<&Block> = b.blocks("master_authorized_networks_config").collect();
        let authorized = match networks_blocks.first() {
            Some(first) => {
                let mut cidrs = Vec::new();
                for nb in &networks_blocks {
                    for c in nb.blocks("cidr_blocks") {
                        cidrs.extend(strings(c, "cidr_block"));
                    }
                }
                Meta::of(first).obj([
                    ("enabled", Meta::of(first).val(true)),
                    ("cidrs", list(cidrs)),
                ])
            }
            None => meta.obj([("enabled", meta.val(false)), ("cidrs", json!([]))]),
        };
        let auth = match b.block("master_auth") {
            Some(a) => {
                let cert = match a.block("client_certificate_config") {
                    Some(c) => Meta::of(c).obj([(
                        "issuecertificate",
                        boolean(c, "issue_client_certificate", false),
                    )]),
                    None => Meta::of(a).obj([("issuecertificate", Meta::of(a).val(false))]),
                };
                Meta::of(a).obj([
                    ("clientcertificate", cert),
                    ("username", string(a, "username", "")),
                    ("password", string(a, "password", "")),
                ])
            }
            None => meta.obj([
                (
                    "clientcertificate",
                    meta.obj([("issuecertificate", meta.val(false))]),
                ),
                ("username", meta.val("")),
                ("password", meta.val("")),
            ]),
        };
        let autoscaling = b.block("cluster_autoscaling").map_or(J::Null, |a| {
            let defaults = a.block("auto_provisioning_defaults").map_or(J::Null, |d| {
                Meta::of(d).obj([
                    ("imagetype", string(d, "image_type", "")),
                    ("serviceaccount", string(d, "service_account", "")),
                    ("management", management(d)),
                ])
            });
            Meta::of(a).obj([
                ("enabled", boolean(a, "enabled", false)),
                ("autoprovisioningdefaults", defaults),
            ])
        });
        let labels = match b.attr("resource_labels") {
            Some(a) => map_of(b, a),
            None => meta.val(json!({})),
        };
        clusters.push((
            b.id.clone(),
            meta.obj([
                ("ipallocationpolicy", alloc),
                ("masterauthorizednetworks", authorized),
                (
                    "networkpolicy",
                    enabled("enabled", "enabled", b.block("network_policy")),
                ),
                (
                    "privatecluster",
                    enabled(
                        "enable_private_nodes",
                        "enableprivatenodes",
                        b.block("private_cluster_config"),
                    ),
                ),
                (
                    "loggingservice",
                    string(b, "logging_service", "logging.googleapis.com/kubernetes"),
                ),
                (
                    "monitoringservice",
                    string(
                        b,
                        "monitoring_service",
                        "monitoring.googleapis.com/kubernetes",
                    ),
                ),
                ("masterauth", auth),
                (
                    "nodeconfig",
                    b.block("node_config")
                        .map_or_else(|| default_node_config(&meta, true), node_config),
                ),
                ("autoscaling", autoscaling),
                (
                    "enableshieldednodes",
                    boolean(b, "enable_shielded_nodes", true),
                ),
                ("enablelegacyabac", boolean(b, "enable_legacy_abac", false)),
                ("resourcelabels", labels),
                (
                    "removedefaultnodepool",
                    boolean(b, "remove_default_node_pool", false),
                ),
                ("enableautpilot", boolean(b, "enable_autopilot", false)),
                (
                    "datapathprovider",
                    string(b, "datapath_provider", "DATAPATH_PROVIDER_UNSPECIFIED"),
                ),
            ]),
        ));
    }
    for p in m.resources("google_container_node_pool") {
        let config = p
            .block("node_config")
            .map_or_else(|| default_node_config(&Meta::of(p), true), node_config);
        let pool = Meta::of(p).obj([("management", management(p)), ("nodeconfig", config)]);
        if let Some(c) = p.attr("cluster").and_then(|a| m.referenced(a, p))
            && c.type_label() == "google_container_cluster"
            && let Some((_, cluster)) = clusters.iter_mut().find(|(id, _)| *id == c.id)
        {
            match cluster.get_mut("nodepools").and_then(J::as_array_mut) {
                Some(list) => list.push(pool),
                None => cluster["nodepools"] = json!([pool]),
            }
            continue;
        }
        let none = Meta::none();
        let off = || none.obj([("enabled", none.val(false))]);
        clusters.push((
            String::new(),
            none.obj([
                ("nodepools", json!([pool])),
                ("ipallocationpolicy", off()),
                ("masterauthorizednetworks", off()),
                ("networkpolicy", off()),
                (
                    "privatecluster",
                    none.obj([("enableprivatenodes", none.val(false))]),
                ),
                ("loggingservice", none.val("")),
                ("monitoringservice", none.val("")),
                (
                    "masterauth",
                    none.obj([
                        (
                            "clientcertificate",
                            none.obj([("issuecertificate", none.val(false))]),
                        ),
                        ("username", none.val("")),
                        ("password", none.val("")),
                    ]),
                ),
                ("nodeconfig", default_node_config(&none, false)),
                ("enableshieldednodes", none.val(false)),
                ("enablelegacyabac", none.val(false)),
                ("resourcelabels", none.val(J::Null)),
                ("removedefaultnodepool", none.val(false)),
                ("enableautpilot", none.val(false)),
            ]),
        ));
    }
    for (_, c) in &mut clusters {
        if let Some(first) = c
            .get("nodepools")
            .and_then(|p| p.get(0))
            .map(|p| p["nodeconfig"].clone())
        {
            c["nodeconfig"] = first;
        }
    }
    list(clusters.into_iter().map(|(_, c)| c).collect())
}

fn member(m: &Modules, b: &Block) -> J {
    let mut default = Meta::of(b).val(false);
    if let Some(a) = b.attr("member")
        && let Some(r) = m.referenced(a, b)
        && r.type_label().ends_with("_default_service_account")
    {
        default = Meta::attr(b, a).val(true);
    }
    Meta::of(b).obj([
        ("member", string(b, "member", "")),
        ("role", string(b, "role", "")),
        ("defaultserviceaccount", default),
    ])
}

fn binding(m: &Modules, b: &Block) -> J {
    let attr = b.attr("members");
    let members: Vec<J> = attr
        .map(|a| {
            strings_of(b, a)
                .iter()
                .map(|v| Meta::attr(b, a).val(v["value"].as_str().unwrap_or_default()))
                .collect()
        })
        .unwrap_or_default();
    let mut includes = Meta::of(b).val(false);
    if let Some(a) = attr
        && let Some(r) = m.referenced(a, b)
        && r.type_label().ends_with("_default_service_account")
    {
        includes = Meta::attr(b, a).val(true);
    }
    Meta::of(b).obj([
        ("members", list(members)),
        ("role", string(b, "role", "")),
        ("includesdefaultserviceaccount", includes),
    ])
}

fn audit_config(b: &Block) -> J {
    let configs: Vec<J> = b
        .blocks("audit_log_config")
        .map(|l| {
            let exempted: Vec<J> = l
                .attr("exempted_members")
                .map(|a| {
                    strings_of(l, a)
                        .iter()
                        .map(|v| Meta::attr(l, a).val(v["value"].as_str().unwrap_or_default()))
                        .collect()
                })
                .unwrap_or_default();
            Meta::of(l).obj([
                ("logtype", string(l, "log_type", "")),
                ("exemptedmembers", list(exempted)),
            ])
        })
        .collect();
    Meta::of(b).obj([
        ("service", string(b, "service", "")),
        ("auditlogconfigs", list(configs)),
    ])
}

fn iam(m: &Modules) -> J {
    let none = Meta::none();
    let orgs: Vec<J> = m
        .resources("google_organization_iam_member")
        .map(|b| none.obj([("members", json!([member(m, b)]))]))
        .collect();
    let folders: Vec<J> = m
        .resources("google_folder_iam_member")
        .map(|b| none.obj([("members", json!([member(m, b)]))]))
        .collect();
    let mut by_id: Vec<(String, String)> = Vec::new();
    let mut projects: Vec<(String, J)> = Vec::new();
    for p in m.resources("google_project") {
        if let Some(a) = p.attr("project_id")
            && let Some(Value::String(id)) = resolved(p, a)
        {
            by_id.retain(|(k, _)| *k != id);
            by_id.push((id, p.id.clone()));
        }
        projects.push((
            p.id.clone(),
            Meta::of(p).obj([("autocreatenetwork", boolean(p, "auto_create_network", true))]),
        ));
    }
    let find = |b: &Block| -> Option<String> {
        let a = b.attr("project");
        if let Some(Value::String(id)) = a.and_then(|a| resolved(b, a))
            && let Some((_, block)) = by_id.iter().find(|(k, _)| *k == id)
        {
            return Some(block.clone());
        }
        a.and_then(|a| m.referenced(a, b)).map(|r| r.id.clone())
    };
    let attach = |b: &Block, field: &'static str, item: J, projects: &mut Vec<(String, J)>| {
        if let Some(id) = find(b)
            && let Some((_, p)) = projects.iter_mut().find(|(k, _)| *k == id)
        {
            match p.get_mut(field).and_then(J::as_array_mut) {
                Some(list) => list.push(item),
                None => p[field] = json!([item]),
            }
            return;
        }
        projects.push((
            String::new(),
            none.obj([
                ("autocreatenetwork", none.val(false)),
                (field, json!([item])),
            ]),
        ));
    };
    for typ in [
        "google_project_iam_member",
        "google_storage_bucket_iam_member",
    ] {
        for b in m.resources(typ) {
            attach(b, "members", member(m, b), &mut projects);
        }
    }
    for typ in ["google_storage_bucket_iam_binding"] {
        for b in m.resources(typ) {
            attach(b, "bindings", binding(m, b), &mut projects);
        }
    }
    for b in m.resources("google_project_iam_audit_config") {
        attach(b, "auditconfigs", audit_config(b), &mut projects);
    }
    let providers: Vec<J> = m
        .resources("google_iam_workload_identity_pool_provider")
        .map(|b| {
            Meta::of(b).obj([
                (
                    "workloadidentitypoolid",
                    string(b, "workload_identity_pool_id", ""),
                ),
                (
                    "workloadidentitypoolproviderid",
                    string(b, "workload_identity_pool_provider_id", ""),
                ),
                ("attributecondition", string(b, "attribute_condition", "")),
            ])
        })
        .collect();
    json!({
        "organizations": list(orgs),
        "folders": list(folders),
        "projects": list(projects.into_iter().map(|(_, p)| p).collect()),
        "workloadidentitypoolproviders": list(providers),
    })
}

fn sql(m: &Modules) -> J {
    list(
        m.resources("google_sql_database_instance")
            .map(|b| {
                let meta = Meta::of(b);
                let replica = b.attr("master_instance_name").map_or_else(|| meta.val(false), |a| Meta::attr(b, a).val(true));
                let mut flags = vec![
                    ("logtempfilesize", meta.val(-1)),
                    ("localinfile", meta.val(false)),
                    ("containeddatabaseauthentication", meta.val(true)),
                    ("crossdbownershipchaining", meta.val(true)),
                    ("logcheckpoints", meta.val(false)),
                    ("logconnections", meta.val(false)),
                    ("logdisconnections", meta.val(false)),
                    ("loglockwaits", meta.val(false)),
                    ("logminmessages", meta.val("")),
                    ("logmindurationstatement", meta.val(-1)),
                ];
                let mut settings_meta = meta.clone();
                let mut backups = meta.obj([("enabled", meta.val(false))]);
                let mut ip = meta.obj([
                    ("requiretls", meta.val(false)),
                    ("sslmode", meta.val("")),
                    ("enableipv4", meta.val(true)),
                ]);
                if let Some(s) = b.block("settings") {
                    settings_meta = Meta::of(s);
                    for f in s.blocks("database_flags") {
                        let (Some(n), Some(v)) = (f.attr("name"), f.attr("value")) else { continue };
                        let Some(Value::String(name)) = resolved(f, n) else { continue };
                        let set = |flags: &mut Vec<(&'static str, J)>, key: &str, val: J| {
                            if let Some(slot) = flags.iter_mut().find(|(k, _)| *k == key) {
                                slot.1 = val;
                            }
                        };
                        let on = Meta::attr(f, v).val(equals(f, "value", "on"));
                        let int_flag = |flags: &mut Vec<(&'static str, J)>, key: &str| match resolved(f, v) {
                            Some(Value::String(text)) => {
                                if let Ok(n) = text.parse::<i64>() {
                                    set(flags, key, Meta::attr(f, n_attr(f, n)).val(n));
                                }
                            }
                            _ => unsure(),
                        };
                        fn n_attr(f: &Block, _: i64) -> &Attr {
                            f.attr("name").unwrap()
                        }
                        match name.as_str() {
                            "log_temp_files" => int_flag(&mut flags, "logtempfilesize"),
                            "log_min_messages" => set(&mut flags, "logminmessages", string(f, "value", "")),
                            "log_min_duration_statement" => int_flag(&mut flags, "logmindurationstatement"),
                            "local_infile" => set(&mut flags, "localinfile", on),
                            "log_checkpoints" => set(&mut flags, "logcheckpoints", on),
                            "log_connections" => set(&mut flags, "logconnections", on),
                            "log_disconnections" => set(&mut flags, "logdisconnections", on),
                            "log_lock_waits" => set(&mut flags, "loglockwaits", on),
                            "contained database authentication" => set(&mut flags, "containeddatabaseauthentication", on),
                            "cross db ownership chaining" => set(&mut flags, "crossdbownershipchaining", on),
                            _ => {}
                        }
                    }
                    if let Some(bk) = s.block("backup_configuration") {
                        backups = Meta::of(bk).obj([("enabled", boolean(bk, "enabled", false))]);
                    }
                    if let Some(c) = s.block("ip_configuration") {
                        let nets: Vec<J> = c
                            .blocks("authorized_networks")
                            .map(|n| json!({"name": string(n, "name", ""), "cidr": string(n, "value", "")}))
                            .collect();
                        ip = Meta::of(c).obj([
                            ("requiretls", boolean(c, "require_ssl", false)),
                            ("sslmode", string(c, "ssl_mode", "")),
                            ("enableipv4", boolean(c, "ipv4_enabled", true)),
                            ("authorizednetworks", list(nets)),
                        ]);
                    }
                }
                meta.obj([
                    ("databaseversion", string(b, "database_version", "")),
                    (
                        "settings",
                        settings_meta.obj([("flags", meta.obj(flags)), ("backups", backups), ("ipconfiguration", ip)]),
                    ),
                    ("isreplica", replica),
                ])
            })
            .collect(),
    )
}

fn buckets(m: &Modules) -> J {
    struct Parented<'a> {
        block: &'a Block,
        bucket_id: String,
        bucket_block: String,
        item: J,
    }
    let parent = |b: &Block| {
        let a = b.attr("bucket");
        let bucket_id = match a.and_then(|a| resolved(b, a)) {
            Some(Value::String(s)) => s,
            _ => String::new(),
        };
        let bucket_block = a
            .and_then(|a| m.referenced(a, b))
            .filter(|r| r.type_label() == "google_storage_bucket")
            .map_or_else(String::new, |r| r.id.clone());
        (bucket_id, bucket_block)
    };
    let members: Vec<Parented> = m
        .resources("google_storage_bucket_iam_member")
        .map(|b| {
            let (bucket_id, bucket_block) = parent(b);
            Parented {
                block: b,
                bucket_id,
                bucket_block,
                item: member(m, b),
            }
        })
        .collect();
    let bindings: Vec<Parented> = m
        .resources("google_storage_bucket_iam_binding")
        .map(|b| {
            let (bucket_id, bucket_block) = parent(b);
            Parented {
                block: b,
                bucket_id,
                bucket_block,
                item: binding(m, b),
            }
        })
        .collect();
    let mut resolved_ids = Vec::new();
    let mut out = Vec::new();
    for b in m.resources("google_storage_bucket") {
        let meta = Meta::of(b);
        let name = match b.attr("name").and_then(|a| resolved(b, a)) {
            Some(Value::String(s)) => s,
            _ => String::new(),
        };
        let mut pick = |list: &[Parented]| -> Vec<J> {
            let mut out = Vec::new();
            for p in list {
                if p.bucket_block == b.id || (!name.is_empty() && name == p.bucket_id) {
                    out.push(p.item.clone());
                    resolved_ids.push(p.block.id.clone());
                }
            }
            out
        };
        let bucket_members = pick(&members);
        let bucket_bindings = pick(&bindings);
        let encryption = match b.block("encryption") {
            Some(e) => {
                Meta::of(e).obj([("defaultkmskeyname", string(e, "default_kms_key_name", ""))])
            }
            None => meta.obj([("defaultkmskeyname", meta.val(""))]),
        };
        let logging = match b.block("logging") {
            Some(l) => Meta::of(l).obj([
                ("logbucket", string(l, "log_bucket", "")),
                ("logobjectprefix", string(l, "log_object_prefix", "")),
            ]),
            None => meta.obj([
                ("logbucket", meta.val("")),
                ("logobjectprefix", meta.val("")),
            ]),
        };
        let versioning = match b.block("versioning") {
            Some(v) => Meta::of(v).obj([("enabled", boolean(v, "enabled", false))]),
            None => meta.obj([("enabled", meta.val(false))]),
        };
        out.push(meta.obj([
            ("name", string(b, "name", "")),
            ("location", string(b, "location", "")),
            (
                "enableuniformbucketlevelaccess",
                boolean(b, "uniform_bucket_level_access", false),
            ),
            ("members", list(bucket_members)),
            ("bindings", list(bucket_bindings)),
            ("encryption", encryption),
            ("logging", logging),
            ("versioning", versioning),
        ]));
    }
    let orphan_members: Vec<J> = members
        .iter()
        .filter(|p| !resolved_ids.contains(&p.block.id))
        .map(|p| p.item.clone())
        .collect();
    let orphan_bindings: Vec<J> = bindings
        .iter()
        .filter(|p| !resolved_ids.contains(&p.block.id))
        .map(|p| p.item.clone())
        .collect();
    if !orphan_members.is_empty() || !orphan_bindings.is_empty() {
        let none = Meta::none();
        out.push(none.obj([
            ("name", none.val("")),
            ("location", none.val("")),
            ("enableuniformbucketlevelaccess", none.val(false)),
            ("members", list(orphan_members)),
            ("bindings", list(orphan_bindings)),
            (
                "encryption",
                none.obj([("defaultkmskeyname", none.val(""))]),
            ),
            (
                "logging",
                none.obj([
                    ("logbucket", none.val("")),
                    ("logobjectprefix", none.val("")),
                ]),
            ),
            ("versioning", none.obj([("enabled", none.val(false))])),
        ]));
    }
    list(out)
}
