use super::*;

pub(super) fn adapt(m: &Modules) -> J {
    let mut out = json!({
        "appservice": appservice(m),
        "authorization": {"roledefinitions": role_definitions(m)},
    });
    for (k, v) in more(m) {
        out[k] = v;
    }
    out
}

/// `AsStringValues` of an attribute that may be absent.
fn values(b: &Block, name: &str) -> J {
    list(strings(b, name))
}

fn appservice(m: &Modules) -> J {
    let services: Vec<J> = m
        .resources("azurerm_linux_web_app")
        .map(|b| {
            let meta = Meta::of(b);
            let identity = b.block("identity").map_or(J::Null, |i| {
                Meta::of(i).obj([("type", string(i, "type", ""))])
            });
            let auth = b.block("auth_settings").map_or(J::Null, |a| {
                Meta::of(a).obj([("enabled", boolean(a, "enabled", false))])
            });
            let site = match b.block("site_config") {
                Some(s) => {
                    let (mut php, mut python) = (J::Null, J::Null);
                    if let Some(stack) = s.block("application_stack") {
                        php = string(stack, "php_version", "");
                        python = string(stack, "python_version", "");
                    }
                    Meta::of(s).obj([
                        ("enablehttp2", boolean(s, "http2_enabled", false)),
                        ("minimumtlsversion", string(s, "minimum_tls_version", "1.2")),
                        ("phpversion", php),
                        ("pythonversion", python),
                        ("ftpsstate", string(s, "ftps_state", "Disabled")),
                    ])
                }
                None => meta.obj([
                    ("ftpsstate", meta.val("Disabled")),
                    ("minimumtlsversion", meta.val("1.2")),
                ]),
            };
            meta.obj([
                ("resource", meta.val(b.type_label())),
                (
                    "enableclientcert",
                    boolean(b, "client_certificate_enabled", false),
                ),
                ("httpsonly", boolean(b, "https_only", false)),
                ("identity", identity),
                ("authentication", auth),
                ("site", site),
            ])
        })
        .collect();
    let functions: Vec<J> = m
        .resources("azurerm_linux_function_app")
        .map(|b| Meta::of(b).obj([("httpsonly", boolean(b, "https_only", false))]))
        .collect();
    json!({"services": list(services), "functionapps": list(functions)})
}

fn role_definitions(m: &Modules) -> J {
    list(
        m.resources("azurerm_role_definition")
            .map(|b| {
                let permissions: Vec<J> = b
                    .blocks("permissions")
                    .map(|p| Meta::of(p).obj([("actions", values(p, "actions"))]))
                    .collect();
                Meta::of(b).obj([
                    ("permissions", list(permissions)),
                    ("assignablescopes", values(b, "assignable_scopes")),
                ])
            })
            .collect(),
    )
}

fn more(m: &Modules) -> Vec<(&'static str, J)> {
    vec![
        ("compute", compute(m)),
        ("container", json!({"kubernetesclusters": clusters(m)})),
        ("network", network(m)),
        ("database", database(m)),
        (
            "datafactory",
            json!({"datafactories": list(m.resources("azurerm_data_factory").map(|b| {
            Meta::of(b).obj([("enablepublicnetwork", boolean(b, "public_network_enabled", true))])
        }).collect())}),
        ),
        (
            "datalake",
            json!({"stores": list(m.resources("azurerm_data_lake_store").map(|b| {
            let mut enabled = Meta::of(b).val(true);
            if let Some(a) = b.attr("encryption_state") {
                if attr_eq(b, a, "Disabled") {
                    enabled = Meta::attr(b, a).val(false);
                } else if attr_eq(b, a, "Enabled") {
                    enabled = Meta::attr(b, a).val(true);
                }
            }
            Meta::of(b).obj([("enableencryption", enabled)])
        }).collect())}),
        ),
        ("keyvault", json!({"vaults": vaults(m)})),
        ("monitor", json!({"logprofiles": log_profiles(m)})),
        ("securitycenter", security_center(m)),
        ("storage", json!({"accounts": accounts(m)})),
        (
            "synapse",
            json!({"workspaces": list(m.resources("azurerm_synapse_workspace").map(|b| {
            Meta::of(b).obj([("enablemanagedvirtualnetwork", boolean(b, "managed_virtual_network_enabled", false))])
        }).collect())}),
        ),
    ]
}

/// `time.Parse(time.RFC3339, s)` formatted back with `time.RFC3339`.
fn rfc3339(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let t = s.get(r)?;
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())
            .flatten()
    };
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, min, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&month)
        || day == 0
        || day > days[month as usize - 1]
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &frac[digits..];
    }
    let zone = match rest {
        "Z" => "Z".to_string(),
        z if z.len() == 6 && (z.starts_with('+') || z.starts_with('-')) && &z[3..4] == ":" => {
            let (h, m) = (num(s.len() - 5..s.len() - 3)?, num(s.len() - 2..s.len())?);
            if h > 23 || m > 59 {
                unsure();
                return None;
            }
            if h == 0 && m == 0 {
                "Z".to_string()
            } else {
                z.to_string()
            }
        }
        _ => return None,
    };
    Some(format!("{}{zone}", &s[..19]))
}

fn expiry(b: &Block) -> J {
    match b.attr("expiration_date") {
        Some(a) => match resolved(b, a) {
            Some(Value::String(s)) => match rfc3339(&s) {
                Some(t) => Meta::attr(b, a).val(t),
                None => Meta::of(b).val("0001-01-01T00:00:00Z"),
            },
            _ => Meta::attr(b, a).unresolved().val("0001-01-01T00:00:00Z"),
        },
        None => Meta::of(b).val("0001-01-01T00:00:00Z"),
    }
}

fn vaults(m: &Modules) -> J {
    let mut secret_orphans = Orphans::new(m, &["azurerm_key_vault_secret"]);
    let mut key_orphans = Orphans::new(m, &["azurerm_key_vault_key"]);
    let secret = |b: &Block| {
        Meta::of(b).obj([
            ("contenttype", string(b, "content_type", "")),
            ("expirydate", expiry(b)),
        ])
    };
    let key = |b: &Block| Meta::of(b).obj([("expirydate", expiry(b))]);
    let mut out = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for b in one.resources("azurerm_key_vault") {
            let meta = Meta::of(b);
            let mut secrets = Vec::new();
            for s in one.referencing(b, "azurerm_key_vault_secret", "key_vault_id") {
                secret_orphans.resolve(&s.id);
                secrets.push(secret(s));
            }
            let mut keys = Vec::new();
            for k in one.referencing(b, "azurerm_key_vault_key", "key_vault_id") {
                key_orphans.resolve(&k.id);
                keys.push(key(k));
            }
            let acls = match b.block("network_acls") {
                Some(n) => Meta::of(n).obj([("defaultaction", string(n, "default_action", ""))]),
                None => Meta::none().obj([("defaultaction", meta.val(""))]),
            };
            out.push(meta.obj([
                ("secrets", list(secrets)),
                ("keys", list(keys)),
                (
                    "enablepurgeprotection",
                    boolean(b, "purge_protection_enabled", false),
                ),
                (
                    "softdeleteretentiondays",
                    int(b, "soft_delete_retention_days", 0),
                ),
                ("networkacls", acls),
            ]));
        }
    }
    let none = Meta::none();
    let orphanage = |field: &'static str, items: Vec<J>| {
        none.obj([
            (field, J::Array(items)),
            ("enablepurgeprotection", none.val(false)),
            ("softdeleteretentiondays", none.val(0)),
            ("networkacls", none.obj([("defaultaction", none.val(""))])),
        ])
    };
    let secrets: Vec<J> = secret_orphans.orphans().map(secret).collect();
    if !secrets.is_empty() {
        out.push(orphanage("secrets", secrets));
    }
    let keys: Vec<J> = key_orphans.orphans().map(key).collect();
    if !keys.is_empty() {
        out.push(orphanage("keys", keys));
    }
    list(out)
}

fn log_profiles(m: &Modules) -> J {
    list(
        m.resources("azurerm_monitor_log_profile")
            .map(|b| {
                let meta = Meta::of(b);
                let retention = match b.block("retention_policy") {
                    Some(r) => Meta::of(r).obj([
                        ("enabled", bool_of(r, r.attr("enabled"), b, false)),
                        ("days", int_of(r, r.attr("days"), b, 0)),
                    ]),
                    None => meta.obj([("enabled", meta.val(false)), ("days", meta.val(0))]),
                };
                meta.obj([
                    ("retentionpolicy", retention),
                    ("categories", values(b, "categories")),
                    ("locations", values(b, "locations")),
                ])
            })
            .collect(),
    )
}

fn security_center(m: &Modules) -> J {
    let contacts: Vec<J> = m
        .resources("azurerm_security_center_contact")
        .map(|b| {
            Meta::of(b).obj([
                (
                    "enablealertnotifications",
                    boolean(b, "alert_notifications", false),
                ),
                (
                    "enablealertstoadmins",
                    boolean(b, "alerts_to_admins", false),
                ),
                ("email", string(b, "email", "")),
                ("phone", string(b, "phone", "")),
            ])
        })
        .collect();
    let subscriptions: Vec<J> = m
        .resources("azurerm_security_center_subscription_pricing")
        .map(|b| Meta::of(b).obj([("tier", string(b, "tier", "Free"))]))
        .collect();
    json!({"contacts": list(contacts), "subscriptions": list(subscriptions)})
}

fn container(b: &Block) -> J {
    let mut access = Meta::of(b).val("off");
    if let Some(a) = b.attr("container_access_type") {
        if attr_eq(b, a, "blob") {
            access = Meta::attr(b, a).val("blob");
        } else if attr_eq(b, a, "container") {
            access = Meta::attr(b, a).val("container");
        }
    }
    Meta::of(b).obj([("publicaccess", access)])
}

fn network_rule(b: &Block) -> J {
    let allow = match b.attr("default_action") {
        Some(a) => Meta::attr(b, a).val(attr_eq(b, a, "Allow")),
        None => Meta::of(b).val(false),
    };
    Meta::of(b).obj([("bypass", values(b, "bypass")), ("allowbydefault", allow)])
}

fn accounts(m: &Modules) -> J {
    let mut out = Vec::new();
    let mut seen = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for b in one.resources("azurerm_storage_account") {
            let meta = Meta::of(b);
            let related = |typ: &'static str| {
                let by_id = one.referencing(b, typ, "storage_account_id");
                if by_id.is_empty() {
                    one.referencing(b, typ, "storage_account_name")
                } else {
                    by_id
                }
            };
            let mut containers = Vec::new();
            for c in related("azurerm_storage_container") {
                seen.push(c.id.clone());
                containers.push(container(c));
            }
            let queues: Vec<J> = related("azurerm_storage_queue")
                .into_iter()
                .map(|q| Meta::of(q).obj([("name", string(q, "name", ""))]))
                .collect();
            let https = match (
                b.attr("enable_https_traffic_only"),
                b.attr("https_traffic_only_enabled"),
            ) {
                (Some(_), Some(_)) => {
                    unsure();
                    J::Null
                }
                (Some(a), None) | (None, Some(a)) => bool_of(b, Some(a), b, true),
                (None, None) => meta.val(true),
            };
            let mut blob_meta = meta.clone();
            let mut retention = meta.obj([("days", meta.val(7))]);
            if let Some(bp) = b.block("blob_properties") {
                blob_meta = Meta::of(bp);
                if let Some(d) = bp.block("delete_retention_policy") {
                    let days = if d.attr("days").is_some() {
                        int(d, "days", 7)
                    } else {
                        meta.val(7)
                    };
                    retention = Meta::of(d).obj([("days", days)]);
                }
            }
            let mut cmk_meta = meta.clone();
            let (mut key_id, mut identity) = (meta.val(""), meta.val(""));
            if let Some(c) = b.block("customer_managed_key") {
                cmk_meta = Meta::of(c);
                if c.attr("key_vault_key_id").is_some() {
                    key_id = string(c, "key_vault_key_id", "");
                }
                if c.attr("user_assigned_identity_id").is_some() {
                    identity = string(c, "user_assigned_identity_id", "");
                }
            }
            let mut queue_props = meta.obj([("enablelogging", meta.val(false))]);
            if let Some(qp) = b.block("queue_properties") {
                let mut fields = vec![("enablelogging", Meta::of(qp).val(false))];
                if let Some(l) = qp.block("logging") {
                    fields[0].1 = Meta::of(l).val(true);
                    fields.push((
                        "logging",
                        Meta::of(l).obj([
                            ("delete", boolean(l, "delete", false)),
                            ("read", boolean(l, "read", false)),
                            ("write", boolean(l, "write", false)),
                            ("version", string(l, "version", "")),
                            ("retentionpolicydays", int(l, "retention_policy_days", 0)),
                        ]),
                    ));
                }
                queue_props = Meta::of(qp).obj(fields);
            }
            out.push(meta.obj([
                (
                    "networkrules",
                    list(b.blocks("network_rules").map(network_rule).collect()),
                ),
                ("enforcehttps", https),
                ("containers", list(containers)),
                ("queueproperties", queue_props),
                ("minimumtlsversion", string(b, "min_tls_version", "TLS1_2")),
                ("queues", list(queues)),
                (
                    "publicnetworkaccess",
                    boolean(b, "public_network_access_enabled", true),
                ),
                (
                    "blobproperties",
                    blob_meta.obj([("deleteretentionpolicy", retention)]),
                ),
                (
                    "accountreplicationtype",
                    string(b, "account_replication_type", ""),
                ),
                (
                    "infrastructureencryptionenabled",
                    boolean(b, "infrastructure_encryption_enabled", false),
                ),
                (
                    "customermanagedkey",
                    cmk_meta.obj([
                        ("keyvaultkeyid", key_id),
                        ("userassignedidentityid", identity),
                    ]),
                ),
            ]));
        }
    }
    let orphans: Vec<J> = m
        .resources("azurerm_storage_container")
        .filter(|c| !seen.contains(&c.id))
        .map(container)
        .collect();
    let none = Meta::none();
    out.push(none.obj([
        ("enforcehttps", none.val(false)),
        ("containers", list(orphans)),
        (
            "queueproperties",
            none.obj([("enablelogging", none.val(false))]),
        ),
        ("minimumtlsversion", none.val("")),
        (
            "blobproperties",
            none.obj([("deleteretentionpolicy", none.obj([("days", none.val(7))]))]),
        ),
        ("accountreplicationtype", none.val("")),
        ("infrastructureencryptionenabled", none.val(false)),
        (
            "customermanagedkey",
            none.obj([
                ("keyvaultkeyid", none.val("")),
                ("userassignedidentityid", none.val("")),
            ]),
        ),
    ]));
    J::Array(out)
}

fn firewall(b: &Block) -> J {
    Meta::of(b).obj([
        ("startip", string(b, "start_ip_address", "")),
        ("endip", string(b, "end_ip_address", "")),
    ])
}

fn database(m: &Modules) -> J {
    let (mut mssql, mut mysql, mut postgres) = (Vec::new(), Vec::new(), Vec::new());
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for b in one.resources("azurerm_mssql_server") {
            let meta = Meta::of(b);
            let alerts: Vec<J> = one
                .referencing(
                    b,
                    "azurerm_mssql_server_security_alert_policy",
                    "server_name",
                )
                .into_iter()
                .map(|a| {
                    Meta::of(a).obj([
                        ("emailaddresses", values(a, "email_addresses")),
                        ("disabledalerts", values(a, "disabled_alerts")),
                        (
                            "emailaccountadmins",
                            boolean(a, "email_account_admins", false),
                        ),
                    ])
                })
                .collect();
            let audits: Vec<J> = one
                .referencing(
                    b,
                    "azurerm_mssql_server_extended_auditing_policy",
                    "server_id",
                )
                .into_iter()
                .chain(b.blocks("extended_auditing_policy"))
                .map(|a| Meta::of(a).obj([("retentionindays", int(a, "retention_in_days", 0))]))
                .collect();
            let rules: Vec<J> = one
                .referencing(b, "azurerm_mssql_firewall_rule", "server_id")
                .into_iter()
                .map(firewall)
                .collect();
            let admins: Vec<J> = b
                .block("azuread_administrator")
                .map(|ad| {
                    let login = match (ad.attr("login_username"), ad.attr("login")) {
                        (Some(_), Some(_)) => {
                            unsure();
                            J::Null
                        }
                        (Some(a), None) | (None, Some(a)) => string_of(ad, Some(a), ad, ""),
                        (None, None) => Meta::of(ad).val(""),
                    };
                    Meta::of(ad).obj([("login", login)])
                })
                .into_iter()
                .collect();
            mssql.push(meta.obj([
                (
                    "server",
                    meta.obj([
                        ("enablesslenforcement", meta.val(false)),
                        ("minimumtlsversion", string(b, "minimum_tls_version", "1.2")),
                        (
                            "enablepublicnetworkaccess",
                            boolean(b, "public_network_access_enabled", true),
                        ),
                        ("firewallrules", list(rules)),
                    ]),
                ),
                ("extendedauditingpolicies", list(audits)),
                ("securityalertpolicies", list(alerts)),
                ("administratorlogin", string(b, "administrator_login", "")),
                ("activedirectoryadministrators", list(admins)),
            ]));
        }
        for b in one.resources("azurerm_mysql_server") {
            let meta = Meta::of(b);
            let rules: Vec<J> = one
                .referencing(b, "azurerm_mysql_firewall_rule", "server_name")
                .into_iter()
                .map(firewall)
                .collect();
            mysql.push(meta.obj([(
                "server",
                meta.obj([
                    (
                        "enablesslenforcement",
                        boolean(b, "ssl_enforcement_enabled", false),
                    ),
                    (
                        "minimumtlsversion",
                        string(b, "ssl_minimal_tls_version_enforced", "TLS1_2"),
                    ),
                    (
                        "enablepublicnetworkaccess",
                        boolean(b, "public_network_access_enabled", true),
                    ),
                    ("firewallrules", list(rules)),
                ]),
            )]));
        }
        for b in one.resources("azurerm_postgresql_server") {
            let meta = Meta::of(b);
            let rules: Vec<J> = one
                .referencing(b, "azurerm_postgresql_firewall_rule", "server_name")
                .into_iter()
                .map(firewall)
                .collect();
            let mut config = vec![
                ("logcheckpoints", meta.val(false)),
                ("connectionthrottling", meta.val(false)),
                ("logconnections", meta.val(false)),
                ("logdisconnections", meta.val(false)),
            ];
            for c in one.referencing(b, "azurerm_postgresql_configuration", "server_name") {
                let key = [
                    "log_checkpoints",
                    "connection_throttling",
                    "log_connections",
                    "log_disconnections",
                ]
                .iter()
                .position(|n| equals(c, "name", n));
                let Some(i) = key else { continue };
                let Some(v) = c.attr("value") else {
                    unsure();
                    continue;
                };
                config[i].1 = Meta::attr(c, v).val(equals(c, "value", "on"));
            }
            let threat = match b.block("threat_detection_policy") {
                Some(t) => Meta::of(t).obj([("enabled", boolean(t, "enabled", false))]),
                None => meta.obj([("enabled", meta.val(false))]),
            };
            postgres.push(meta.obj([
                (
                    "server",
                    meta.obj([
                        (
                            "enablesslenforcement",
                            boolean(b, "ssl_enforcement_enabled", false),
                        ),
                        (
                            "minimumtlsversion",
                            string(b, "ssl_minimal_tls_version_enforced", "TLS1_2"),
                        ),
                        (
                            "enablepublicnetworkaccess",
                            boolean(b, "public_network_access_enabled", true),
                        ),
                        ("firewallrules", list(rules)),
                    ]),
                ),
                ("config", meta.obj(config)),
                (
                    "georedundantbackupenabled",
                    boolean(b, "geo_redundant_backup_enabled", false),
                ),
                ("threatdetectionpolicy", threat),
            ]));
        }
    }
    json!({"mssqlservers": list(mssql), "mysqlservers": list(mysql), "postgresqlservers": list(postgres)})
}

fn compute(m: &Modules) -> J {
    let linux: Vec<J> = m
        .resources("azurerm_linux_virtual_machine")
        .map(|b| {
            let meta = Meta::of(b);
            let mut custom = meta.val("");
            if let Some(a) = b.attr("custom_data")
                && let Some(Value::String(text)) = resolved(b, a)
            {
                let decoded = go_base64(&text).unwrap_or_else(|| text.clone().into_bytes());
                match String::from_utf8(decoded) {
                    Ok(s) => custom = Meta::attr(b, a).val(s),
                    Err(_) => unsure(),
                }
            }
            let mut nics = Vec::new();
            if let Some(a) = b.attr("network_interface_ids") {
                for id in strings_of(b, a) {
                    match m.referenced(a, b) {
                        Some(nic) => nics.push(network_interface(m, nic)),
                        None => {
                            let im = &id;
                            let at = |v: J| {
                                let mut x = im.clone();
                                x["value"] = v;
                                x
                            };
                            nics.push(Meta::none().obj([
                                ("enableipforwarding", at(J::Bool(false))),
                                ("subnetid", at("".into())),
                                ("haspublicip", at(J::Bool(false))),
                                ("publicipaddress", at("".into())),
                            ]));
                        }
                    }
                }
            }
            meta.obj([
                (
                    "virtualmachine",
                    meta.obj([("customdata", custom), ("networkinterfaces", list(nics))]),
                ),
                (
                    "osprofilelinuxconfig",
                    meta.obj([(
                        "disablepasswordauthentication",
                        boolean(b, "disable_password_authentication", true),
                    )]),
                ),
            ])
        })
        .collect();
    let disks: Vec<J> = m
        .resources("azurerm_managed_disk")
        .map(|b| {
            let encryption = match b.block("encryption_settings") {
                Some(e) => Meta::of(e).obj([("enabled", boolean(e, "enabled", true))]),
                None => Meta::of(b).obj([("enabled", Meta::of(b).val(true))]),
            };
            Meta::of(b).obj([("encryption", encryption)])
        })
        .collect();
    json!({"linuxvirtualmachines": list(linux), "manageddisks": list(disks)})
}

fn clusters(m: &Modules) -> J {
    list(
        m.resources("azurerm_kubernetes_cluster")
            .map(|b| {
                let meta = Meta::of(b);
                let profile = match b.block("network_profile") {
                    Some(n) => {
                        Meta::of(n).obj([("networkpolicy", string(n, "network_policy", ""))])
                    }
                    None => meta.obj([("networkpolicy", meta.val(""))]),
                };
                let ranges = b
                    .block("api_server_access_profile")
                    .map_or(J::Null, |p| list(strings(p, "authorized_ip_ranges")));
                let mut addon_meta = meta.clone();
                let mut oms = meta.obj([("enabled", meta.val(false))]);
                let mut policy = meta.obj([("enabled", meta.val(false))]);
                if let Some(a) = b.block("addon_profile") {
                    addon_meta = Meta::of(a);
                    if let Some(o) = a.block("oms_agent") {
                        oms = Meta::of(o).obj([("enabled", boolean(o, "enabled", false))]);
                    }
                    if let Some(p) = a.block("azure_policy") {
                        policy = Meta::of(p).obj([("enabled", boolean(p, "enabled", false))]);
                    }
                }
                if let Some(o) = b.block("oms_agent") {
                    oms = Meta::of(o).obj([("enabled", Meta::of(o).val(true))]);
                }
                if let Some(a) = b.attr("azure_policy_enabled") {
                    policy = Meta::attr(b, a)
                        .obj([("enabled", boolean(b, "azure_policy_enabled", false))]);
                }
                let mut rbac = meta.obj([("enabled", meta.val(false))]);
                if let Some(r) = b.block("role_based_access_control") {
                    rbac = Meta::of(r).obj([("enabled", boolean(r, "enabled", false))]);
                }
                if let Some(a) = b.attr("role_based_access_control_enabled") {
                    rbac = Meta::attr(b, a).obj([(
                        "enabled",
                        boolean(b, "role_based_access_control_enabled", false),
                    )]);
                }
                if let Some(ad) = b.block("azure_active_directory_role_based_access_control")
                    && ad.attr("azure_rbac_enabled").is_some()
                    && !(rbac["enabled"]["value"] == true
                        && rbac["enabled"]["unresolvable"] != true)
                {
                    rbac =
                        Meta::of(ad).obj([("enabled", boolean(ad, "azure_rbac_enabled", false))]);
                }
                let pools: Vec<J> = b
                    .block("default_node_pool")
                    .map(|p| {
                        Meta::of(p).obj([
                            (
                                "diskencryptionsetid",
                                string(p, "disk_encryption_set_id", ""),
                            ),
                            ("nodetype", string(p, "type", "VirtualMachineScaleSets")),
                        ])
                    })
                    .into_iter()
                    .collect();
                meta.obj([
                    ("networkprofile", profile),
                    (
                        "enableprivatecluster",
                        boolean(b, "private_cluster_enabled", false),
                    ),
                    ("apiserverauthorizedipranges", ranges),
                    (
                        "addonprofile",
                        addon_meta.obj([("omsagent", oms), ("azurepolicy", policy)]),
                    ),
                    ("rolebasedaccesscontrol", rbac),
                    (
                        "diskencryptionsetid",
                        string(b, "disk_encryption_set_id", ""),
                    ),
                    ("agentpools", list(pools)),
                ])
            })
            .collect(),
    )
}

/// `common.ParsePortRange` with wildcards; `None` for an invalid range.
fn port_range(input: &str, meta: &Meta) -> Option<J> {
    let input = input.trim();
    let range = |a: i64, b: i64| {
        (a != -1 && b != -1).then(|| meta.obj([("start", meta.val(a)), ("end", meta.val(b))]))
    };
    if input == "*" {
        return range(0, 65535);
    }
    if let Some((a, b)) = input.split_once('-') {
        return range(a.trim().parse().ok()?, b.trim().parse().ok()?);
    }
    let v = input.parse().ok()?;
    range(v, v)
}

fn sg_rule(b: &Block) -> J {
    let meta = Meta::of(b);
    let mut allow = meta.val(true);
    if let Some(a) = b.attr("access") {
        if attr_eq(b, a, "Allow") {
            allow = Meta::attr(b, a).val(true);
        } else if attr_eq(b, a, "Deny") {
            allow = Meta::attr(b, a).val(false);
        }
    }
    let mut outbound = meta.val(false);
    if let Some(a) = b.attr("direction") {
        if attr_eq(b, a, "Inbound") {
            outbound = Meta::attr(b, a).val(false);
        } else if attr_eq(b, a, "Outbound") {
            outbound = Meta::attr(b, a).val(true);
        }
    }
    let side = |prefix: &str, prefixes: &str, ranges: &str, single: &str| {
        let mut addresses = Vec::new();
        if matches!(
            b.attr(prefix).and_then(|a| resolved(b, a)),
            Some(Value::String(_))
        ) {
            addresses.push(string(b, prefix, ""));
        } else if b.attr(prefixes).is_some() {
            addresses.extend(strings(b, prefixes));
        }
        let mut ports = Vec::new();
        if let Some(a) = b.attr(ranges) {
            let am = Meta::attr(b, a);
            for v in strings_of(b, a) {
                ports.extend(port_range(v["value"].as_str().unwrap_or_default(), &am));
            }
        } else if let Some(a) = b.attr(single) {
            let am = Meta::attr(b, a);
            match resolved(b, a) {
                Some(Value::String(s)) => ports.extend(port_range(&s, &am)),
                Some(v) if is_number(&v) => {
                    let n = as_number(&v) as i64;
                    ports.push(am.obj([("start", am.val(n)), ("end", am.val(n))]));
                }
                _ => {}
            }
        }
        (list(addresses), list(ports))
    };
    let (src, src_ports) = side(
        "source_address_prefix",
        "source_address_prefixes",
        "source_port_ranges",
        "source_port_range",
    );
    let (dst, dst_ports) = side(
        "destination_address_prefix",
        "destination_address_prefixes",
        "destination_port_ranges",
        "destination_port_range",
    );
    meta.obj([
        ("outbound", outbound),
        ("allow", allow),
        ("sourceaddresses", src),
        ("sourceports", src_ports),
        ("destinationaddresses", dst),
        ("destinationports", dst_ports),
        ("protocol", string(b, "protocol", "")),
    ])
}

fn attr_eq(b: &Block, a: &Attr, want: &str) -> bool {
    matches!(resolved(b, a), Some(Value::String(s)) if s.eq_ignore_ascii_case(want))
}

fn network_interface(m: &Modules, b: &Block) -> J {
    let meta = Meta::of(b);
    let forwarding = match (
        b.attr("ip_forwarding_enabled"),
        b.attr("enable_ip_forwarding"),
    ) {
        (Some(_), Some(_)) => {
            unsure();
            meta.val(false)
        }
        (Some(a), None) | (None, Some(a)) => bool_of(b, Some(a), b, false),
        (None, None) => meta.val(false),
    };
    let mut seen = Vec::new();
    let mut groups = Vec::new();
    let mut add = |a: Option<&Attr>, parent: &Block| {
        if let Some(g) = a.and_then(|a| m.referenced(a, parent))
            && !seen.contains(&g.id)
        {
            seen.push(g.id.clone());
            groups.push(Meta::of(g).obj([(
                "rules",
                list(g.blocks("security_rule").map(sg_rule).collect()),
            )]));
        }
    };
    add(b.attr("network_security_group_id"), b);
    for assoc in m.referencing(
        b,
        "azurerm_network_interface_security_group_association",
        "network_interface_id",
    ) {
        add(assoc.attr("network_security_group_id"), assoc);
    }
    let configs: Vec<J> = b
        .blocks("ip_configuration")
        .map(|c| {
            let public = string(c, "public_ip_address_id", "");
            let has = if public["unresolvable"] == false {
                let mut h = public.clone();
                h["value"] = J::Bool(public["value"] != "");
                h
            } else {
                Meta::of(c).clone().unresolved().val(false)
            };
            Meta::of(c).obj([
                ("subnetid", string(c, "subnet_id", "")),
                ("primary", boolean(c, "primary", false)),
                ("haspublicip", has),
                ("publicipaddress", public),
            ])
        })
        .collect();
    let primary = configs
        .iter()
        .find(|c| c["primary"]["value"] == true)
        .or_else(|| configs.first())
        .cloned();
    let (subnet, public, has) = match &primary {
        Some(p) => (
            p["subnetid"].clone(),
            p["publicipaddress"].clone(),
            p["haspublicip"].clone(),
        ),
        None => (meta.val(""), meta.val(""), meta.val(false)),
    };
    meta.obj([
        ("enableipforwarding", forwarding),
        ("securitygroups", list(groups)),
        ("subnetid", subnet),
        ("haspublicip", has),
        ("publicipaddress", public),
        ("ipconfigurations", J::Array(configs)),
    ])
}

fn network(m: &Modules) -> J {
    let mut groups: Vec<(String, J)> = Vec::new();
    for b in m.resources("azurerm_network_security_group") {
        groups.push((
            b.id.clone(),
            Meta::of(b).obj([(
                "rules",
                list(b.blocks("security_rule").map(sg_rule).collect()),
            )]),
        ));
    }
    for r in m.resources("azurerm_network_security_rule") {
        let rule = sg_rule(r);
        if let Some(g) = r
            .attr("network_security_group_name")
            .and_then(|a| m.referenced(a, r))
            && let Some((_, group)) = groups.iter_mut().find(|(id, _)| *id == g.id)
        {
            match group.get_mut("rules").and_then(J::as_array_mut) {
                Some(rules) => rules.push(rule),
                None => group["rules"] = json!([rule]),
            }
            continue;
        }
        groups.push((String::new(), Meta::none().obj([("rules", json!([rule]))])));
    }
    let logs: Vec<J> = m
        .resources("azurerm_network_watcher_flow_log")
        .map(|b| {
            let meta = Meta::of(b);
            let retention = match b.block("retention_policy") {
                Some(r) => Meta::of(r).obj([
                    ("enabled", boolean(r, "enabled", false)),
                    ("days", int(r, "days", 0)),
                ]),
                None => meta.obj([("enabled", meta.val(false)), ("days", meta.val(0))]),
            };
            meta.obj([
                ("enabled", boolean(b, "enabled", false)),
                ("retentionpolicy", retention),
            ])
        })
        .collect();
    let nics: Vec<J> = m
        .resources("azurerm_network_interface")
        .map(|b| network_interface(m, b))
        .collect();
    json!({
        "securitygroups": list(groups.into_iter().map(|(_, g)| g).collect()),
        "networkwatcherflowlogs": list(logs),
        "networkinterfaces": list(nics),
    })
}
