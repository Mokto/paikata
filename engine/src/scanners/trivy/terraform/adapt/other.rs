use super::*;

pub(super) fn adapt(m: &Modules, state: &mut J) {
    state["cloudstack"] = json!({"compute": {"instances": list(m.resources("cloudstack_instance").map(|b| {
        let user_data = match b.attr("user_data").and_then(|a| resolved(b, a).map(|v| (a, v))) {
            Some((a, Value::String(text))) => {
                let decoded = go_base64(&text).unwrap_or_else(|| text.clone().into_bytes());
                match String::from_utf8(decoded) {
                    Ok(s) => Meta::attr(b, a).val(s),
                    Err(_) => {
                        unsure();
                        J::Null
                    }
                }
            }
            _ => Meta::of(b).val(""),
        };
        Meta::of(b).obj([("userdata", user_data)])
    }).collect())}});
    state["digitalocean"] = digitalocean(m);
    state["github"] = json!({
        "repositories": list(m.resources("github_repository").map(|b| {
            let mut public = Meta::of(b).val(true);
            if let Some(a) = b.attr("private") {
                match resolved(b, a) {
                    Some(v) if is_true(&v) => public = Meta::attr(b, a).val(false),
                    Some(v) if is_false(&v) => public = Meta::attr(b, a).val(true),
                    _ => {}
                }
            }
            if let Some(a) = b.attr("visibility") {
                if equals(b, "visibility", "private") || equals(b, "visibility", "internal") {
                    public = Meta::attr(b, a).val(false);
                } else if equals(b, "visibility", "public") {
                    public = Meta::attr(b, a).val(true);
                }
            }
            Meta::of(b).obj([
                ("public", public),
                ("vulnerabilityalerts", boolean(b, "vulnerability_alerts", false)),
                ("archived", boolean(b, "archived", false)),
            ])
        }).collect()),
        "environmentsecrets": list(m.resources("github_actions_environment_secret").map(|b| Meta::of(b).obj([
            ("repository", string(b, "repository", "")),
            ("environment", string(b, "environment", "")),
            ("secretname", string(b, "secret_name", "")),
            ("plaintextvalue", string(b, "plaintext_value", "")),
            ("encryptedvalue", string(b, "encrypted_value", "")),
        ])).collect()),
        "branchprotections": list(m.resources("github_branch_protection").map(|b| {
            Meta::of(b).obj([("requiresignedcommits", boolean(b, "require_signed_commits", false))])
        }).collect()),
    });
    state["kubernetes"] = json!({"networkpolicies": list(m.resources("kubernetes_network_policy").map(network_policy).collect())});
    state["nifcloud"] = nifcloud(m);
    state["openstack"] = openstack(m);
    state["oracle"] = json!({"compute": {"addressreservations": list(m.resources("opc_compute_ip_address_reservation").map(|b| {
        Meta::of(b).obj([("pool", string(b, "ip_address_pool", ""))])
    }).collect())}});
}

/// `Attribute.IsFalse`.
fn is_false(v: &Value) -> bool {
    match v {
        Value::Bool(b) => !b,
        Value::String(s) => s.trim_matches('"').eq_ignore_ascii_case("false"),
        Value::Number(n) => n.get() == 0.0,
        _ => false,
    }
}

fn digitalocean(m: &Modules) -> J {
    let droplets: Vec<J> = m
        .resources("digitalocean_droplet")
        .map(|b| {
            Meta::of(b).obj([(
                "sshkeys",
                if b.attr("ssh_keys").is_some() {
                    list(strings(b, "ssh_keys"))
                } else {
                    J::Null
                },
            )])
        })
        .collect();
    let firewalls: Vec<J> = m
        .resources("digitalocean_firewall")
        .map(|b| {
            let inbound: Vec<J> = b
                .blocks("inbound_rule")
                .map(|r| {
                    Meta::of(r).obj([("sourceaddresses", list(strings(r, "source_addresses")))])
                })
                .collect();
            let outbound: Vec<J> = b
                .blocks("outbound_rule")
                .map(|r| {
                    Meta::of(r).obj([(
                        "destinationaddresses",
                        list(strings(r, "destination_addresses")),
                    )])
                })
                .collect();
            Meta::of(b).obj([
                ("inboundrules", list(inbound)),
                ("outboundrules", list(outbound)),
            ])
        })
        .collect();
    let balancers: Vec<J> = m
        .resources("digitalocean_loadbalancer")
        .map(|b| {
            let rules: Vec<J> = b
                .blocks("forwarding_rule")
                .map(|r| Meta::of(r).obj([("entryprotocol", string(r, "entry_protocol", ""))]))
                .collect();
            Meta::of(b).obj([
                (
                    "redirecthttptohttps",
                    boolean(b, "redirect_http_to_https", false),
                ),
                ("forwardingrules", list(rules)),
            ])
        })
        .collect();
    let clusters: Vec<J> = m
        .resources("digitalocean_kubernetes_cluster")
        .map(|b| {
            Meta::of(b).obj([
                ("autoupgrade", boolean(b, "auto_upgrade", false)),
                ("surgeupgrade", boolean(b, "surge_upgrade", false)),
            ])
        })
        .collect();
    let buckets: Vec<J> = m
        .resources("digitalocean_spaces_bucket")
        .map(|b| {
            let versioning = match b.block("versioning") {
                Some(v) => Meta::of(v).obj([("enabled", boolean(v, "enabled", false))]),
                None => Meta::of(b).obj([("enabled", Meta::of(b).val(false))]),
            };
            Meta::of(b).obj([
                ("name", string(b, "name", "")),
                ("acl", string(b, "acl", "private")),
                ("forcedestroy", boolean(b, "force_destroy", false)),
                ("versioning", versioning),
            ])
        })
        .collect();
    json!({
        "compute": {
            "droplets": list(droplets),
            "firewalls": list(firewalls),
            "loadbalancers": list(balancers),
            "kubernetesclusters": list(clusters),
        },
        "spaces": {"buckets": list(buckets)},
    })
}

fn network_policy(b: &Block) -> J {
    let meta = Meta::of(b);
    let ports = |p: &Block| {
        Meta::of(p).obj([
            ("number", string(p, "number", "")),
            ("protocol", string(p, "protocol", "")),
        ])
    };
    let cidr = |t: &Block| match t.block("ip_block") {
        Some(ip) => string_of(ip, ip.attr("cidr"), t, ""),
        None => Meta::of(t).val(""),
    };
    let (mut egress, mut ingress) = (meta.obj([]), meta.obj([]));
    if let Some(spec) = b.block("spec") {
        if let Some(e) = spec.block("egress") {
            egress = Meta::of(e).obj([
                ("ports", list(e.blocks("ports").map(ports).collect())),
                ("destinationcidrs", list(e.blocks("to").map(cidr).collect())),
            ]);
        }
        if let Some(i) = spec.block("ingress") {
            ingress = Meta::of(i).obj([
                ("ports", list(i.blocks("ports").map(ports).collect())),
                ("sourcecidrs", list(i.blocks("from").map(cidr).collect())),
            ]);
        }
    }
    meta.obj([("spec", meta.obj([("egress", egress), ("ingress", ingress)]))])
}

fn openstack(m: &Modules) -> J {
    let instances: Vec<J> = m
        .resources("openstack_compute_instance_v2")
        .map(|b| Meta::of(b).obj([("adminpassword", string(b, "admin_pass", ""))]))
        .collect();
    let (mut allow, mut deny) = (Vec::new(), Vec::new());
    for b in m.resources("openstack_fw_rule_v1") {
        let rule = Meta::of(b).obj([
            ("source", string(b, "source_ip_address", "")),
            ("destination", string(b, "destination_ip_address", "")),
            ("sourceport", string(b, "source_port", "")),
            ("destinationport", string(b, "destination_port", "")),
            ("enabled", boolean(b, "enabled", true)),
        ]);
        if equals(b, "action", "allow") {
            allow.push(rule);
        } else if equals(b, "action", "deny") {
            deny.push(rule);
        }
    }
    let firewall = if allow.is_empty() && deny.is_empty() {
        J::Null
    } else {
        json!({"allowrules": list(allow), "denyrules": list(deny)})
    };
    let mut groups: Vec<(String, J)> = m
        .resources("openstack_networking_secgroup_v2")
        .map(|b| {
            (
                b.id.clone(),
                Meta::of(b).obj([
                    ("name", string(b, "name", "")),
                    ("description", string(b, "description", "")),
                ]),
            )
        })
        .collect();
    for r in m.resources("openstack_networking_secgroup_rule_v2") {
        let rm = Meta::of(r);
        let mut ether = rm.val(4);
        if let Some(a) = r.attr("ethertype") {
            if equals(r, "ethertype", "IPv4") {
                ether = Meta::attr(r, a).val(4);
            } else if equals(r, "ethertype", "IPv6") {
                ether = Meta::attr(r, a).val(6);
            }
        }
        let mut ingress = rm.val(true);
        if let Some(a) = r.attr("direction") {
            if equals(r, "direction", "egress") {
                ingress = Meta::attr(r, a).val(false);
            } else if equals(r, "direction", "ingress") {
                ingress = Meta::attr(r, a).val(true);
            }
        }
        let rule = rm.obj([
            ("isingress", ingress),
            ("ethertype", ether),
            ("protocol", string(r, "protocol", "tcp")),
            ("portmin", int(r, "port_range_min", 0)),
            ("portmax", int(r, "port_range_max", 0)),
            ("cidr", string(r, "remote_ip_prefix", "")),
        ]);
        if let Some(g) = r.attr("security_group_id").and_then(|a| m.referenced(a, r))
            && let Some((_, group)) = groups.iter_mut().find(|(id, _)| *id == g.id)
        {
            match group.get_mut("rules").and_then(J::as_array_mut) {
                Some(list) => list.push(rule),
                None => group["rules"] = json!([rule]),
            }
            continue;
        }
        let none = Meta::none();
        groups.push((
            String::new(),
            none.obj([
                ("name", none.val("")),
                ("description", none.val("")),
                ("rules", json!([rule])),
            ]),
        ));
    }
    json!({
        "compute": {"instances": list(instances), "firewall": firewall},
        "networking": {"securitygroups": list(groups.into_iter().map(|(_, g)| g).collect())},
    })
}

fn nic(b: &Block, owner: &Block, vip: J) -> J {
    Meta::of(b).obj([
        ("networkid", string_of(b, b.attr("network_id"), owner, "")),
        ("isvipnetwork", vip),
    ])
}

fn nifcloud(m: &Modules) -> J {
    let mut orphans = Orphans::new(m, &["nifcloud_security_group_rule"]);
    let sg_rule = |r: &Block| {
        Meta::of(r).obj([
            ("description", string(r, "description", "")),
            ("cidr", string(r, "cidr_ip", "")),
        ])
    };
    let mut groups = Vec::new();
    for b in m.resources("nifcloud_security_group") {
        let (mut ingress, mut egress) = (Vec::new(), Vec::new());
        for r in m.referencing(b, "nifcloud_security_group_rule", "security_group_names") {
            orphans.resolve(&r.id);
            if equals(r, "type", "IN") {
                ingress.push(sg_rule(r));
            }
            if equals(r, "type", "OUT") {
                egress.push(sg_rule(r));
            }
        }
        groups.push(Meta::of(b).obj([
            ("description", string(b, "description", "")),
            ("ingressrules", list(ingress)),
            ("egressrules", list(egress)),
        ]));
    }
    let (mut ingress, mut egress, mut any) = (Vec::new(), Vec::new(), false);
    for r in orphans.orphans() {
        any = true;
        if equals(r, "type", "IN") {
            ingress.push(sg_rule(r));
        }
        if equals(r, "type", "OUT") {
            egress.push(sg_rule(r));
        }
    }
    if any {
        let none = Meta::none();
        groups.push(none.obj([
            ("description", none.val("")),
            ("ingressrules", list(ingress)),
            ("egressrules", list(egress)),
        ]));
    }
    let instances: Vec<J> = m
        .resources("nifcloud_instance")
        .map(|b| {
            let nics: Vec<J> = b
                .blocks("network_interface")
                .map(|n| {
                    Meta::of(n).obj([("networkid", string_of(n, n.attr("network_id"), b, ""))])
                })
                .collect();
            Meta::of(b).obj([
                ("securitygroup", string(b, "security_group", "")),
                ("networkinterfaces", list(nics)),
            ])
        })
        .collect();
    let records: Vec<J> = m
        .resources("nifcloud_dns_record")
        .map(|b| {
            Meta::of(b).obj([
                ("type", string(b, "type", "")),
                ("record", string(b, "record", "")),
            ])
        })
        .collect();
    let cidr_rules = |b: &Block| {
        list(
            b.blocks("rule")
                .map(|r| string_of(r, r.attr("cidr_ip"), b, ""))
                .collect(),
        )
    };
    let nas_groups: Vec<J> = m
        .resources("nifcloud_nas_security_group")
        .map(|b| {
            Meta::of(b).obj([
                ("description", string(b, "description", "")),
                ("cidrs", cidr_rules(b)),
            ])
        })
        .collect();
    let nas: Vec<J> = m
        .resources("nifcloud_nas_instance")
        .map(|b| Meta::of(b).obj([("networkid", string(b, "network_id", "net-COMMON_PRIVATE"))]))
        .collect();
    let elb_listener = |b: &Block| Meta::of(b).obj([("protocol", string(b, "protocol", ""))]);
    let elbs: Vec<J> = m
        .resources("nifcloud_elb")
        .map(|b| {
            let nics: Vec<J> = b
                .blocks("network_interface")
                .map(|n| nic(n, b, bool_of(n, n.attr("is_vip_network"), b, true)))
                .collect();
            let mut listeners = vec![elb_listener(b)];
            listeners.extend(
                m.referencing(b, "nifcloud_elb_listener", "elb_id")
                    .into_iter()
                    .map(elb_listener),
            );
            Meta::of(b).obj([
                ("networkinterfaces", list(nics)),
                ("listeners", J::Array(listeners)),
            ])
        })
        .collect();
    let lb_listener = |b: &Block| {
        let meta = Meta::of(b);
        let mut protocol = meta.val("");
        if let Some(a) = b.attr("load_balancer_port")
            && let Some(v) = resolved(b, a).filter(is_number)
        {
            protocol = Meta::attr(b, a).val(match as_number(&v) {
                21.0 => "FTP",
                80.0 => "HTTP",
                443.0 => "HTTPS",
                _ => "custom",
            });
        }
        let mut policy = meta.val("");
        for name in ["ssl_policy_id", "ssl_policy_name"] {
            if matches!(
                b.attr(name).and_then(|a| resolved(b, a)),
                Some(Value::String(_))
            ) {
                policy = string(b, name, "");
            }
        }
        meta.obj([("protocol", protocol), ("tlspolicy", policy)])
    };
    let lbs: Vec<J> = m
        .resources("nifcloud_load_balancer")
        .map(|b| {
            let mut listeners = vec![lb_listener(b)];
            listeners.extend(
                m.referencing(b, "nifcloud_load_balancer_listener", "load_balancer_name")
                    .into_iter()
                    .map(lb_listener),
            );
            Meta::of(b).obj([("listeners", J::Array(listeners))])
        })
        .collect();
    let routers: Vec<J> = m
        .resources("nifcloud_router")
        .map(|b| {
            let nics: Vec<J> = b
                .blocks("network_interface")
                .map(|n| nic(n, b, Meta::of(n).val(false)))
                .collect();
            Meta::of(b).obj([
                ("securitygroup", string(b, "security_group", "")),
                ("networkinterfaces", list(nics)),
            ])
        })
        .collect();
    let gateways: Vec<J> = m
        .resources("nifcloud_vpn_gateway")
        .map(|b| Meta::of(b).obj([("securitygroup", string(b, "security_group", ""))]))
        .collect();
    let db_groups: Vec<J> = m
        .resources("nifcloud_db_security_group")
        .map(|b| {
            Meta::of(b).obj([
                ("description", string(b, "description", "")),
                ("cidrs", cidr_rules(b)),
            ])
        })
        .collect();
    let dbs: Vec<J> = m
        .resources("nifcloud_db_instance")
        .map(|b| {
            Meta::of(b).obj([
                (
                    "backupretentionperioddays",
                    int(b, "backup_retention_period", 0),
                ),
                ("engine", string(b, "engine", "")),
                ("engineversion", string(b, "engine_version", "")),
                ("networkid", string(b, "network_id", "net-COMMON_PRIVATE")),
                ("publicaccess", boolean(b, "publicly_accessible", true)),
            ])
        })
        .collect();
    let certs: Vec<J> = m
        .resources("nifcloud_ssl_certificate")
        .map(|b| {
            let never = "0001-01-01T00:00:00Z";
            let expiration = match b.attr("certificate") {
                None => Meta::of(b).unresolved().val(never),
                Some(a) => match resolved(b, a) {
                    Some(Value::String(pem)) => match not_after(&pem) {
                        Some(t) => Meta::attr(b, a).val(t),
                        None => Meta::attr(b, a).unresolved().val(never),
                    },
                    _ => Meta::attr(b, a).unresolved().val(never),
                },
            };
            Meta::of(b).obj([("expiration", expiration)])
        })
        .collect();
    json!({
        "computing": {"securitygroups": list(groups), "instances": list(instances)},
        "dns": {"records": list(records)},
        "nas": {"nassecuritygroups": list(nas_groups), "nasinstances": list(nas)},
        "network": {"elasticloadbalancers": list(elbs), "loadbalancers": list(lbs), "routers": list(routers), "vpngateways": list(gateways)},
        "rdb": {"dbsecuritygroups": list(db_groups), "dbinstances": list(dbs)},
        "sslcertificate": {"servercertificates": list(certs)},
    })
}

/// One DER TLV: tag, contents and the rest.
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, b| (a << 8) | *b as usize);
        if len < 0x80 {
            return None;
        }
        (len, &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// `pem.Decode` and `x509.ParseCertificate(...).NotAfter`, for the certificate shapes whose
/// outcome is clear. `None` when Go would fail; `unsure` for everything in between.
fn not_after(pem: &str) -> Option<String> {
    let begin = pem.find("-----BEGIN ")?;
    let rest = &pem[begin + 11..];
    let (kind, rest) = rest.split_once("-----")?;
    let end_marker = format!("-----END {kind}-----");
    let end = rest.find(&end_marker)?;
    let body = &rest[..end];
    if body.contains(':') {
        unsure();
        return None;
    }
    let clean: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    use base64::Engine;
    let der = match base64::engine::general_purpose::STANDARD.decode(clean) {
        Ok(d) => d,
        Err(_) => {
            unsure();
            return None;
        }
    };
    let parsed = (|| {
        let (t, cert, trailing) = tlv(&der)?;
        if t != 0x30 || !trailing.is_empty() {
            return None;
        }
        let (t, tbs, rest) = tlv(cert)?;
        let (t2, _, rest) = tlv(rest)?;
        let (t3, _, rest) = tlv(rest)?;
        if t != 0x30 || t2 != 0x30 || t3 != 0x03 || !rest.is_empty() {
            return None;
        }
        let mut cur = tbs;
        if cur.first() == Some(&0xa0) {
            cur = tlv(cur)?.2;
        }
        let (t, _, rest) = tlv(cur)?; // serial
        let (t2, _, rest) = tlv(rest)?; // signature algorithm
        let (t3, _, rest) = tlv(rest)?; // issuer
        let (t4, validity, rest) = tlv(rest)?;
        let (t5, _, rest) = tlv(rest)?; // subject
        let (t6, spki, _) = tlv(rest)?;
        if (t, t2, t3, t4, t5, t6) != (0x02, 0x30, 0x30, 0x30, 0x30, 0x30) {
            return None;
        }
        let (alg_t, alg, _) = tlv(spki)?;
        let (oid_t, oid, params) = tlv(alg)?;
        if alg_t != 0x30 || oid_t != 0x06 {
            return None;
        }
        const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        const ED25519: &[u8] = &[0x2b, 0x65, 0x70];
        if oid != RSA && oid != EC && oid != ED25519 {
            return Some(None);
        }
        if oid == EC {
            let (_, curve, _) = tlv(params)?;
            let curves: [&[u8]; 3] = [
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
                &[0x2b, 0x81, 0x04, 0x00, 0x22],
                &[0x2b, 0x81, 0x04, 0x00, 0x23],
            ];
            if !curves.contains(&curve) {
                return Some(None);
            }
        }
        let (_, _, rest) = tlv(validity)?;
        let (t, time, _) = tlv(rest)?;
        let text = std::str::from_utf8(time).ok()?;
        let full = match (t, text.len()) {
            (0x17, 13) => {
                let yy: u32 = text[..2].parse().ok()?;
                format!("{}{}", if yy >= 50 { "19" } else { "20" }, text)
            }
            (0x18, 15) => text.to_string(),
            _ => return None,
        };
        if !full.ends_with('Z') || !full[..14].bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        Some(Some(format!(
            "{}-{}-{}T{}:{}:{}Z",
            &full[0..4],
            &full[4..6],
            &full[6..8],
            &full[8..10],
            &full[10..12],
            &full[12..14]
        )))
    })();
    match parsed {
        Some(Some(t)) => Some(t),
        // Another key type or a structure this reader doesn't follow: Go may still parse it.
        _ => {
            unsure();
            None
        }
    }
}
