mod adapt;
mod eval;
mod gate;
mod hcl;
mod value;

use super::{Value, required};
pub(super) use adapt::cloudformation::decode as cloudformation;
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

/// Review and evaluate Terraform inputs (path to text). `None` when any file fails the
/// syntax review: Trivy then scans every Terraform file and reports the issue.
pub(super) fn decode(
    files: BTreeMap<String, String>,
    budget: usize,
) -> Option<(Vec<super::Configuration>, BTreeMap<String, usize>)> {
    let mut parsed = BTreeMap::new();
    for (path, text) in files {
        let body = hcl::review(&text)?;
        parsed.insert(path, (body, text));
    }
    let mut fallback = gate::Fallback::new();
    let mut budget = i64::try_from(budget).ok()?;
    let ids = eval::Ids::new();
    let configs = gate::configurations(&parsed, &mut budget, &mut fallback, &ids)
        .into_iter()
        .map(|c| super::Configuration {
            paths: c.paths,
            states: c.states,
        })
        .collect();
    Some((
        configs,
        fallback
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    ))
}

type Hit = (String, &'static str, String, u64);

/// Hits, and whether a cause without a location is reported unlocated, as Trivy does for
/// CloudFormation, instead of failing.
#[derive(Default)]
struct Checks(Vec<Hit>, bool);

fn items(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn managed(v: &Value) -> bool {
    v["__defsec_metadata"]["managed"] == true
}

fn value(v: &Value) -> &str {
    v["value"].as_str().unwrap_or_default()
}

fn number(v: &Value) -> Result<i64> {
    v["value"].as_i64().ok_or_else(|| anyhow::anyhow!("number"))
}

fn all_ips(addr: &Value) -> bool {
    matches!(
        value(addr).to_ascii_lowercase().as_str(),
        "0.0.0.0/0"
            | "::/0"
            | "0000:0000:0000:0000:0000:0000:0000:0000/0"
            | "*"
            | "internet"
            | "any"
    )
}

fn public(addr: &Value, multiple: bool) -> Result<bool> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let text = value(addr);
    if text.is_empty() || all_ips(addr) {
        return Ok(!text.is_empty());
    }
    let (host, bits) = text
        .split_once('/')
        .map_or((text, None), |(host, bits)| (host, Some(bits)));
    let ip = host.parse::<IpAddr>()?;
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = bits.map(str::parse::<u32>).transpose()?.unwrap_or(width);
    ensure!(prefix <= width);
    if multiple && prefix == width {
        return Ok(false);
    }
    let mask = u128::MAX.checked_shr(prefix + 128 - width).unwrap_or(0);
    let private = match ip {
        IpAddr::V4(v) => {
            let internal = |a: Ipv4Addr| {
                a.is_loopback()
                    || a.is_private()
                    || a.is_link_local()
                    || matches!(a.octets(), [100, 64..=127, _, _])
            };
            internal(v) && internal(Ipv4Addr::from_bits(v.to_bits() | mask as u32))
        }
        IpAddr::V6(v) => {
            ensure!(v.to_ipv4_mapped().is_none());
            let internal =
                |a: Ipv6Addr| a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local();
            internal(v) && internal(Ipv6Addr::from_bits(v.to_bits() | mask))
        }
    };
    Ok(!private)
}

fn port_range(port: &Value) -> Result<std::ops::RangeInclusive<i64>> {
    Ok(number(&port["start"])?..=number(&port["end"])?)
}

fn undescribed(o: &Value) -> bool {
    matches!(value(&o["description"]), "" | "Managed by Terraform")
}

fn document(field: &Value) -> Result<Value> {
    let source = value(field);
    ensure!(source.len() <= 1 << 20);
    Ok(serde_json::from_str(source)?)
}

fn actions(statement: &Value) -> impl Iterator<Item = &str> {
    items(&statement["Action"]).iter().filter_map(Value::as_str)
}

fn allows_bucket_access(statement: &Value) -> bool {
    (statement["Resource"] == "*" || items(&statement["Resource"]) == ["*"])
        && statement["Effect"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("allow"))
        && ["s3:get*", "s3:put*"]
            .iter()
            .all(|op| actions(statement).any(|a| a.eq_ignore_ascii_case(op)))
}

fn catalog<'a>(rules: &'a Value, key: &str) -> Result<&'a [Value]> {
    let entries = items(&rules[key]);
    ensure!(!entries.is_empty());
    Ok(entries)
}

impl Checks {
    fn fail(&mut self, id: &'static str, cause: &Value, failed: bool) -> Result<()> {
        if failed {
            let loc = cause.get("__defsec_metadata").unwrap_or(cause);
            let line = loc["startline"].as_u64().unwrap_or_default();
            ensure!(self.0.len() < 250_000);
            if line == 0 && self.1 && loc["filepath"] == "" {
                self.0.push((String::new(), id, String::new(), 0));
                return Ok(());
            }
            ensure!(line > 0);
            self.0.push((
                required(loc, "filepath")?.into(),
                id,
                required(loc, "resource")?.into(),
                line,
            ));
        }
        Ok(())
    }

    fn enabled(&mut self, id: &'static str, field: &Value) -> Result<()> {
        self.fail(id, field, field["value"] == false)
    }

    fn missing(&mut self, id: &'static str, field: &Value) -> Result<()> {
        self.fail(id, field, value(field).is_empty())
    }

    fn unrestricted(&mut self, id: &'static str, addresses: &Value) -> Result<()> {
        let values = items(addresses);
        // Trivy also merges complementary CIDRs. Leave those sets to its network library.
        ensure!(values.len() <= 1);
        for addr in values {
            ensure!(all_ips(addr) || !value(addr).ends_with("/0"));
            self.fail(id, addr, all_ips(addr))?;
        }
        Ok(())
    }

    fn gateway(&mut self, gateway: &Value, rules: &Value) -> Result<()> {
        for version in ["v1", "v2"] {
            for domain in items(&gateway[version]["domainnames"]) {
                let policy = &domain["securitypolicy"];
                self.fail(
                    "AWS-0005",
                    domain,
                    policy["unresolvable"] != true
                        && !catalog(rules, "apigateway_secure_policies")?
                            .contains(&policy["value"]),
                )?;
            }
            for api in items(&gateway[version]["apis"]) {
                for stage in items(&api["stages"]).iter().filter(|s| managed(s)) {
                    self.missing("AWS-0001", &stage["accesslogging"]["cloudwatchloggrouparn"])?;
                    if version == "v1" && managed(api) {
                        self.enabled("AWS-0003", &stage["xraytracingenabled"])?;
                        for settings in items(&stage["restmethodsettings"])
                            .iter()
                            .filter(|s| managed(s))
                        {
                            let cache = &settings["cacheenabled"];
                            self.enabled("AWS-0190", cache)?;
                            if cache["value"] == true {
                                self.enabled("AWS-0002", &settings["cachedataencrypted"])?;
                            }
                        }
                    }
                }
                if !managed(api) {
                    continue;
                }
                for method in items(&api["resources"])
                    .iter()
                    .flat_map(|r| items(&r["methods"]))
                {
                    let auth = &method["authorizationtype"];
                    self.fail(
                        "AWS-0004",
                        auth,
                        value(auth) == "NONE"
                            && value(&method["httpmethod"]) != "OPTION"
                            && method["apikeyrequired"]["value"] == false,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn iam(&mut self, iam: &Value) -> Result<()> {
        for group in items(&iam["groups"]) {
            let mut mfa = false;
            for policy in items(&group["policies"]) {
                let doc = document(&policy["document"])?;
                mfa |= items(&doc["Statement"]).iter().any(|s| {
                    s["Condition"].as_object().is_some_and(|c| {
                        c.values()
                            .any(|op| op.get("aws:MultiFactorAuthPresent").is_some())
                    })
                });
            }
            self.fail("AWS-0123", group, !mfa)?;
        }
        for user in items(&iam["users"]) {
            self.fail("AWS-0143", user, !items(&user["policies"]).is_empty())?;
            if value(&user["name"]) == "root" {
                for key in items(&user["accesskeys"]) {
                    self.fail("AWS-0141", key, key["active"]["value"] == true)?;
                }
            }
        }
        for policy in items(&iam["policies"]) {
            self.iam_policy(&policy["document"], false)?;
        }
        // Trivy reports a shared policy once for the policy and once across all attached roles.
        let mut attached = BTreeSet::new();
        for policy in items(&iam["roles"])
            .iter()
            .flat_map(|role| items(&role["policies"]))
        {
            let field = &policy["document"];
            if attached.insert((
                field["filepath"].as_str(),
                field["resource"].as_str(),
                field["startline"].as_u64(),
            )) {
                self.iam_policy(field, true)?;
            }
        }
        Ok(())
    }

    fn iam_policy(&mut self, field: &Value, attached: bool) -> Result<()> {
        let doc = document(field)?;
        let statements = items(&doc["Statement"]);
        if !attached {
            let pass_role = |effect: &str| {
                statements
                    .iter()
                    .any(|s| s["Effect"] == effect && actions(s).any(|a| a == "iam:PassRole"))
            };
            self.fail("AWS-0342", field, pass_role("Allow") && !pass_role("Deny"))?;
        }
        let mut allowed = None;
        let mut denied = false;
        for statement in statements {
            let effect = statement["Effect"].as_str().unwrap_or_default();
            for action in actions(statement).filter(|a| a.eq_ignore_ascii_case("s3:*")) {
                if effect.eq_ignore_ascii_case("allow") {
                    ensure!(allowed.replace(action).is_none_or(|a| a == action));
                }
                denied |= effect.eq_ignore_ascii_case("deny");
            }
        }
        self.fail("AWS-0345", field, allowed.is_some() && !denied)?;
        self.fail(
            "AWS-0346",
            field,
            statements.iter().any(allows_bucket_access),
        )
    }

    fn aws(&mut self, aws: &Value, rules: &Value) -> Result<()> {
        self.gateway(&aws["apigateway"], rules)?;
        self.iam(&aws["iam"])?;
        for d in items(&aws["cloudfront"]["distributions"]) {
            let logging = &d["logging"];
            if logging["v2"]["enabled"]["value"] != true {
                self.missing("AWS-0010", &logging["bucket"])?;
            }
            self.missing("AWS-0011", &d["wafid"])?;
            for behavior in std::iter::once(&d["defaultcachebehaviour"])
                .chain(items(&d["orderercachebehaviours"]))
            {
                let protocol = &behavior["viewerprotocolpolicy"];
                self.fail("AWS-0012", protocol, value(protocol) == "allow-all")?;
            }
            let cert = &d["viewercertificate"];
            let tls = &cert["minimumprotocolversion"];
            self.fail(
                "AWS-0013",
                tls,
                cert["cloudfrontdefaultcertificate"]["value"] != true
                    && !matches!(value(tls), "TLSv1.2_2021" | "TLSv1.2_2025" | "TLSv1.3_2025"),
            )?;
        }
        for lb in items(&aws["elb"]["loadbalancers"])
            .iter()
            .filter(|lb| managed(lb))
        {
            for listener in items(&lb["listeners"]) {
                let policy = &listener["tlspolicy"];
                self.fail(
                    "AWS-0047",
                    policy,
                    !value(policy).is_empty()
                        && !catalog(rules, "elb_secure_policies")?.contains(&policy["value"]),
                )?;
                self.fail(
                    "AWS-0054",
                    listener,
                    value(&lb["type"]) == "application"
                        && value(&listener["protocol"]) == "HTTP"
                        && !items(&listener["defaultactions"])
                            .iter()
                            .any(|a| value(&a["type"]) == "redirect"),
                )?;
            }
            let kind = value(&lb["type"]);
            if kind == "application" {
                self.enabled("AWS-0052", &lb["dropinvalidheaderfields"])?;
            }
            if kind != "gateway" {
                self.enabled("AWS-0053", &lb["internal"])?;
            }
        }
        for d in items(&aws["elasticsearch"]["domains"]) {
            self.enabled("AWS-0042", &d["logpublishing"]["auditenabled"])?;
            self.enabled("AWS-0043", &d["transitencryption"]["enabled"])?;
            self.enabled("AWS-0046", &d["endpoint"]["enforcehttps"])?;
            self.enabled("AWS-0048", &d["atrestencryption"]["enabled"])?;
            let policy = &d["endpoint"]["tlspolicy"];
            self.fail(
                "AWS-0126",
                policy,
                !matches!(
                    value(policy),
                    "Policy-Min-TLS-1-2-2019-07"
                        | "Policy-Min-TLS-1-2-PFS-2023-10"
                        | "Policy-Min-TLS-1-2-RFC9151-FIPS-2024-08"
                ),
            )?;
        }
        for c in items(&aws["msk"]["clusters"]) {
            self.enabled("AWS-0179", &c["encryptionatrest"]["enabled"])?;
            let tls = &c["encryptionintransit"]["clientbroker"];
            self.fail(
                "AWS-0073",
                tls,
                matches!(value(tls), "TLS_PLAINTEXT" | "PLAINTEXT"),
            )?;
            let logs = &c["logging"]["broker"];
            self.fail(
                "AWS-0074",
                logs,
                ["s3", "cloudwatch", "firehose"]
                    .iter()
                    .all(|k| logs[k]["enabled"]["value"] != true),
            )?;
        }
        for group in items(&aws["redshift"]["securitygroups"]) {
            self.fail(
                "AWS-0083",
                &group["description"],
                managed(group) && undescribed(group),
            )?;
            self.fail("AWS-0085", group, true)?;
        }
        for c in items(&aws["redshift"]["clusters"]) {
            let enc = &c["encryption"];
            self.fail(
                "AWS-0084",
                enc,
                enc["enabled"]["value"] != true || value(&enc["kmskeyid"]).is_empty(),
            )?;
            self.missing("AWS-0127", &c["subnetgroupname"])?;
        }
        let athena = &aws["athena"];
        for d in items(&athena["databases"]) {
            self.missing("AWS-0006", &d["encryption"]["type"])?;
        }
        for w in items(&athena["workgroups"]) {
            self.missing("AWS-0006", &w["encryption"]["type"])?;
            self.enabled("AWS-0007", &w["enforceconfiguration"])?;
        }
        let cache = &aws["elasticache"];
        for g in items(&cache["replicationgroups"]) {
            self.enabled("AWS-0045", &g["atrestencryptionenabled"])?;
            self.enabled("AWS-0051", &g["transitencryptionenabled"])?;
        }
        for g in items(&cache["securitygroups"]) {
            self.fail("AWS-0049", &g["description"], managed(g) && undescribed(g))?;
        }
        for c in items(&cache["clusters"]) {
            let retention = &c["snapshotretentionlimit"];
            self.fail(
                "AWS-0050",
                retention,
                value(&c["engine"]) == "redis"
                    && value(&c["nodetype"]) != "cache.t1.micro"
                    && number(retention)? == 0,
            )?;
        }
        let trails = items(&aws["cloudtrail"]["trails"]);
        let logged: BTreeSet<_> = trails
            .iter()
            .map(|t| value(&t["bucketname"]))
            .filter(|n| !n.is_empty())
            .collect();
        for b in items(&aws["s3"]["buckets"]) {
            ensure!(items(&b["grants"]).is_empty());
            // A policy letting the logging service write makes this a log bucket.
            let log_policy = |exact: bool| -> Result<bool> {
                for policy in items(&b["bucketpolicies"]) {
                    let doc = document(&policy["document"])?;
                    if items(&doc["Statement"]).iter().any(|s| {
                        let effect = s["Effect"].as_str().unwrap_or_default();
                        (if exact {
                            effect == "Allow"
                        } else {
                            effect.eq_ignore_ascii_case("allow")
                        }) && s["Action"].as_array().is_some_and(|a| {
                            a.iter().any(|a| {
                                a.as_str()
                                    .is_some_and(|a| a.eq_ignore_ascii_case("s3:putobject"))
                            })
                        }) && s["Principal"]["Service"]
                            .as_array()
                            .is_some_and(|s| s.iter().any(|s| s == "logging.s3.amazonaws.com"))
                    }) {
                        return Ok(true);
                    }
                }
                Ok(false)
            };
            let name = &b["name"];
            let acl = &b["acl"];
            let access = &b["publicaccessblock"];
            for (id, key) in [
                ("AWS-0086", "blockpublicacls"),
                ("AWS-0087", "blockpublicpolicy"),
                ("AWS-0091", "ignorepublicacls"),
                ("AWS-0093", "restrictpublicbuckets"),
            ] {
                if access.is_null() {
                    self.fail(id, b, true)?;
                } else {
                    self.enabled(id, &access[key])?;
                }
            }
            self.fail("AWS-0094", b, access.is_null())?;
            self.fail("AWS-0320", name, value(name).contains('.'))?;
            let public = matches!(
                value(acl),
                "public-read" | "public-read-write" | "authenticated-read" | "website"
            ) && (access.is_null()
                || managed(access)
                    && access["ignorepublicacls"]["value"] != true
                    && access["blockpublicacls"]["value"] != true);
            self.fail("AWS-0092", acl, public)?;
            self.enabled("AWS-0090", &b["versioning"]["enabled"])?;
            let logging = &b["logging"]["enabled"];
            if value(acl) != "log-delivery-write" && !log_policy(true)? {
                self.enabled("AWS-0089", logging)?;
            }
            let enc = &b["encryption"];
            self.fail(
                "AWS-0132",
                enc,
                !value(acl).eq_ignore_ascii_case("log-delivery-write")
                    && !log_policy(false)?
                    && value(&enc["kmskeyid"]).is_empty(),
            )?;
            if logged.contains(value(name)) {
                self.fail("AWS-0161", b, public)?;
                self.fail("AWS-0163", name, logging["value"] != true)?;
            }
        }
        for t in trails {
            self.enabled("AWS-0014", &t["ismultiregion"])?;
            self.missing("AWS-0015", &t["kmskeyid"])?;
            self.enabled("AWS-0016", &t["enablelogfilevalidation"])?;
            self.missing("AWS-0162", &t["cloudwatchlogsloggrouparn"])?;
        }
        for g in items(&aws["cloudwatch"]["loggroups"]) {
            self.missing("AWS-0017", &g["kmskeyid"])?;
        }
        for project in items(&aws["codebuild"]["projects"]) {
            for settings in std::iter::once(&project["artifactsettings"])
                .chain(items(&project["secondaryartifactsettings"]))
            {
                self.enabled("AWS-0018", &settings["encryptionenabled"])?;
            }
        }
        let cfg = &aws["config"]["configurationaggregrator"];
        if managed(cfg) {
            self.enabled("AWS-0019", &cfg["sourceallregions"])?;
        }
        for c in items(&aws["documentdb"]["clusters"]) {
            self.fail(
                "AWS-0020",
                c,
                !items(&c["enabledlogexports"])
                    .iter()
                    .any(|log| matches!(value(log), "audit" | "profiler")),
            )?;
            self.enabled("AWS-0021", &c["storageencrypted"])?;
            self.missing("AWS-0022", &c["kmskeyid"])?;
        }
        for c in items(&aws["neptune"]["clusters"]) {
            self.enabled("AWS-0075", &c["logging"]["audit"])?;
            self.enabled("AWS-0076", &c["storageencrypted"])?;
            self.missing("AWS-0128", &c["kmskeyid"])?;
        }
        for c in items(&aws["dynamodb"]["daxclusters"]) {
            self.enabled("AWS-0023", &c["serversideencryption"]["enabled"])?;
            self.enabled("AWS-0024", &c["pointintimerecovery"])?;
        }
        for t in items(&aws["dynamodb"]["tables"]) {
            self.enabled("AWS-0024", &t["pointintimerecovery"])?;
            let enc = &t["serversideencryption"];
            if enc["enabled"]["value"] == true {
                let key = &enc["kmskeyid"];
                self.fail(
                    "AWS-0025",
                    key,
                    matches!(value(key), "" | "alias/aws/dynamodb"),
                )?;
            } else {
                self.enabled("AWS-0025", &enc["enabled"])?;
            }
        }
        let ec2 = &aws["ec2"];
        for acl in items(&ec2["networkacls"]) {
            for rule in items(&acl["rules"]) {
                if value(&rule["action"]) != "allow" {
                    continue;
                }
                let protocol = &rule["protocol"];
                self.fail(
                    "AWS-0102",
                    protocol,
                    matches!(value(protocol), "-1" | "all"),
                )?;
                let ports = number(&rule["fromport"])?..=number(&rule["toport"])?;
                let remote = match value(protocol).to_ascii_lowercase().as_str() {
                    "-1" | "all" => true,
                    "tcp" | "6" => ports.contains(&22) || ports.contains(&3389),
                    _ => false,
                };
                if value(&rule["type"]) == "ingress" && remote {
                    for addr in items(&rule["cidrs"]) {
                        self.fail("AWS-0105", addr, all_ips(addr))?;
                    }
                }
            }
        }
        for sg in items(&ec2["securitygroups"]) {
            self.fail(
                "AWS-0099",
                &sg["description"],
                managed(sg) && sg["isdefault"]["value"] != true && undescribed(sg),
            )?;
            for rule in items(&sg["ingressrules"])
                .iter()
                .chain(items(&sg["egressrules"]))
            {
                self.fail(
                    "AWS-0124",
                    &rule["description"],
                    managed(rule) && undescribed(rule),
                )?;
            }
            for rule in items(&sg["ingressrules"]) {
                let protocol = value(&rule["protocol"]).to_ascii_lowercase();
                let ports = number(&rule["fromport"])?..=number(&rule["toport"])?;
                if matches!(protocol.as_str(), "-1" | "all")
                    || matches!(protocol.as_str(), "6" | "17" | "tcp" | "udp")
                        && (ports.contains(&22) || ports.contains(&3389))
                {
                    self.unrestricted("AWS-0107", &rule["cidrs"])?;
                }
            }
            for rule in items(&sg["egressrules"]) {
                self.unrestricted("AWS-0104", &rule["cidrs"])?;
            }
        }
        for ami in items(&ec2["requestedamis"]) {
            self.fail("AWS-0344", ami, items(&ami["owners"]).is_empty())?;
        }
        for v in items(&ec2["volumes"]) {
            self.enabled("AWS-0026", &v["encryption"]["enabled"])?;
            self.missing("AWS-0027", &v["encryption"]["kmskeyid"])?;
        }
        for (collection, imds, userdata, encryption) in [
            ("launchtemplates", "AWS-0130", "AWS-0129", None),
            ("instances", "AWS-0028", "AWS-0029", Some("AWS-0131")),
            (
                "launchconfigurations",
                "AWS-0130",
                "AWS-0122",
                Some("AWS-0008"),
            ),
        ] {
            for entry in items(&ec2[collection]) {
                let vm = if collection == "launchtemplates" {
                    &entry["instance"]
                } else {
                    entry
                };
                if collection == "launchconfigurations" {
                    self.fail(
                        "AWS-0009",
                        &vm["associatepublicip"],
                        vm["associatepublicip"]["value"] == true,
                    )?;
                }
                self.fail(userdata, &vm["userdata"], vm["userdata"]["value"] == true)?;
                let options = &vm["metadataoptions"];
                let tokens = &options["httptokens"];
                self.fail(
                    imds,
                    tokens,
                    value(tokens) != "required" && value(&options["httpendpoint"]) != "disabled",
                )?;
                let Some(encryption) = encryption else {
                    continue;
                };
                for device in
                    std::iter::once(&vm["rootblockdevice"]).chain(items(&vm["ebsblockdevices"]))
                {
                    self.enabled(encryption, &device["encrypted"])?;
                }
            }
        }
        for vpc in items(&ec2["vpcs"]) {
            self.fail("AWS-0101", vpc, vpc["isdefault"]["value"] == true)?;
            self.enabled("AWS-0178", &vpc["flowlogsenabled"])?;
        }
        for s in items(&ec2["subnets"]) {
            self.fail(
                "AWS-0164",
                &s["mappubliciponlaunch"],
                s["mappubliciponlaunch"]["value"] == true,
            )?;
        }
        for r in items(&aws["ecr"]["repositories"]) {
            for policy in items(&r["policies"]) {
                let field = &policy["document"];
                let doc = document(field)?;
                self.fail(
                    "AWS-0032",
                    field,
                    items(&doc["Statement"]).iter().any(|s| {
                        let principal = &s["Principal"];
                        (principal == "*" || items(&principal["AWS"]).iter().any(|p| p == "*"))
                            && actions(s)
                                .any(|a| a.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("ecr:")))
                    }),
                )?;
            }
            self.enabled("AWS-0030", &r["imagescanning"]["scanonpush"])?;
            self.enabled("AWS-0031", &r["imagetagsimmutable"])?;
            self.kms("AWS-0033", &r["encryption"])?;
        }
        for c in items(&aws["ecs"]["clusters"]) {
            self.enabled("AWS-0034", &c["settings"]["containerinsightsenabled"])?;
        }
        for task in items(&aws["ecs"]["taskdefinitions"]) {
            for volume in items(&task["volumes"]) {
                self.enabled(
                    "AWS-0035",
                    &volume["efsvolumeconfiguration"]["transitencryptionenabled"],
                )?;
            }
            let mut names = BTreeSet::new();
            let mut secrets = BTreeSet::new();
            for container in items(&task["containerdefinitions"]) {
                for env in items(&container["environment"]) {
                    let raw = value(&env["name"]);
                    let name = raw.to_lowercase();
                    let sensitive = !name.starts_with("token_type")
                        && !name.starts_with("version")
                        && [
                            "password",
                            "secret",
                            "private_key",
                            "aws_access_key_id",
                            "token",
                            "api_key",
                        ]
                        .iter()
                        .any(|part| name.contains(part));
                    self.fail("AWS-0036", container, sensitive && names.insert(raw))?;
                    if env["value"]["value"] == true {
                        // Squealer descriptions distinguish repeated values but never leave the decoder.
                        ensure!(secrets.insert(raw));
                        self.fail("AWS-0036", container, true)?;
                    }
                }
            }
        }
        for config in items(&aws["emr"]["securityconfiguration"]) {
            let field = &config["configuration"];
            if value(field).is_empty() {
                continue;
            }
            let doc = document(field)?;
            let enc = &doc["EncryptionConfiguration"];
            self.fail("AWS-0137", field, enc["EnableAtRestEncryption"] == false)?;
            self.fail("AWS-0138", field, enc["EnableInTransitEncryption"] == false)?;
            let disk = &enc["AtRestEncryptionConfiguration"]["LocalDiskEncryptionConfiguration"];
            self.fail("AWS-0139", field, disk["EncryptionKeyProviderType"] == "")?;
        }
        for fs in items(&aws["efs"]["filesystems"]) {
            self.enabled("AWS-0037", &fs["encrypted"])?;
        }
        for c in items(&aws["eks"]["clusters"]) {
            for name in [
                "api",
                "audit",
                "authenticator",
                "controllermanager",
                "scheduler",
            ] {
                self.enabled("AWS-0038", &c["logging"][name])?;
            }
            let enc = &c["encryption"];
            if enc["secrets"]["value"] == true {
                self.missing("AWS-0039", &enc["kmskeyid"])?;
            } else {
                self.enabled("AWS-0039", &enc["secrets"])?;
            }
            if c["publicaccessenabled"]["value"] == true {
                self.fail("AWS-0040", &c["publicaccessenabled"], true)?;
                for cidr in items(&c["publicaccesscidrs"]) {
                    self.fail("AWS-0041", cidr, public(cidr, false)?)?;
                }
            }
        }
        let policy = &aws["iam"]["passwordpolicy"];
        if managed(policy) {
            self.fail(
                "AWS-0056",
                policy,
                number(&policy["reusepreventioncount"])? < 5,
            )?;
            self.enabled("AWS-0058", &policy["requirelowercase"])?;
            self.enabled("AWS-0059", &policy["requirenumbers"])?;
            self.enabled("AWS-0060", &policy["requiresymbols"])?;
            self.enabled("AWS-0061", &policy["requireuppercase"])?;
            self.fail(
                "AWS-0062",
                &policy["maxagedays"],
                number(&policy["maxagedays"])? > 90,
            )?;
            self.fail(
                "AWS-0063",
                &policy["minimumlength"],
                number(&policy["minimumlength"])? < 14,
            )?;
        }
        for s in items(&aws["kinesis"]["streams"]) {
            self.kms("AWS-0064", &s["encryption"])?;
        }
        for k in items(&aws["kms"]["keys"]) {
            if value(&k["usage"]) != "SIGN_VERIFY" {
                self.enabled("AWS-0065", &k["rotationenabled"])?;
            }
        }
        for f in items(&aws["lambda"]["functions"]) {
            let mode = &f["tracing"]["mode"];
            self.fail("AWS-0066", mode, managed(f) && value(mode) != "Active")?;
            for p in items(&f["permissions"]) {
                if value(&p["principal"]).ends_with(".amazonaws.com") {
                    self.missing("AWS-0067", &p["sourcearn"])?;
                }
            }
        }
        for b in items(&aws["mq"]["brokers"]) {
            self.enabled("AWS-0070", &b["logging"]["audit"])?;
            self.enabled("AWS-0071", &b["logging"]["general"])?;
            self.fail(
                "AWS-0072",
                &b["publicaccess"],
                b["publicaccess"]["value"] == true,
            )?;
        }
        for c in items(&aws["rds"]["clusters"]) {
            ensure!(items(&c["instances"]).is_empty());
            self.retention(c)?;
            let enc = &c["encryption"];
            if enc["encryptstorage"]["value"] == true {
                self.missing("AWS-0079", &enc["kmskeyid"])?;
            } else {
                self.enabled("AWS-0079", &enc["encryptstorage"])?;
            }
            self.enabled("AWS-0343", &c["deletionprotection"])?;
        }
        for db in items(&aws["rds"]["instances"]) {
            self.retention(db)?;
            let insights = &db["performanceinsights"];
            self.fail(
                "AWS-0078",
                db,
                insights["enabled"]["value"] == true && value(&insights["kmskeyid"]).is_empty(),
            )?;
            if value(&db["replicationsourcearn"]).is_empty() {
                self.enabled("AWS-0080", &db["encryption"]["encryptstorage"])?;
            }
            self.enabled("AWS-0133", &insights["enabled"])?;
            if matches!(value(&db["engine"]), "mysql" | "postgres") {
                self.enabled("AWS-0176", &db["iamauthenabled"])?;
            }
            self.enabled("AWS-0177", &db["deletionprotection"])?;
            self.fail(
                "AWS-0180",
                &db["publicaccess"],
                db["publicaccess"]["value"] == true,
            )?;
        }
        for t in items(&aws["sns"]["topics"]) {
            let key = &t["encryption"]["kmskeyid"];
            self.missing("AWS-0095", key)?;
            self.fail("AWS-0136", key, value(key) == "alias/aws/sns")?;
        }
        for q in items(&aws["sqs"]["queues"]) {
            for policy in items(&q["policies"]) {
                let field = &policy["document"];
                let doc = document(field)?;
                self.fail(
                    "AWS-0097",
                    field,
                    items(&doc["Statement"]).iter().any(|s| {
                        s["Effect"] == "Allow"
                            && actions(s).any(|a| a == "*" || a.eq_ignore_ascii_case("sqs:*"))
                    }),
                )?;
            }
            if !managed(q) {
                continue;
            }
            let enc = &q["encryption"];
            let key = &enc["kmskeyid"];
            self.fail(
                "AWS-0096",
                enc,
                value(key).is_empty() && enc["managedencryption"]["value"] == false,
            )?;
            self.fail("AWS-0135", key, value(key) == "alias/aws/sqs")?;
        }
        for s in items(&aws["ssm"]["secrets"]) {
            let key = &s["kmskeyid"];
            self.fail(
                "AWS-0098",
                key,
                matches!(value(key), "" | "alias/aws/secretsmanager"),
            )?;
        }
        for w in items(&aws["workspaces"]["workspaces"]) {
            for name in ["rootvolume", "uservolume"] {
                let enc = &w[name]["encryption"];
                self.fail("AWS-0109", enc, enc["enabled"]["value"] == false)?;
            }
        }
        Ok(())
    }

    fn kms(&mut self, id: &'static str, enc: &Value) -> Result<()> {
        if value(&enc["type"]) == "KMS" {
            self.missing(id, &enc["kmskeyid"])
        } else {
            self.fail(id, &enc["type"], true)
        }
    }

    fn retention(&mut self, db: &Value) -> Result<()> {
        let days = &db["backupretentionperioddays"];
        self.fail(
            "AWS-0077",
            days,
            value(&db["replicationsourcearn"]).is_empty() && number(days)? < 2,
        )
    }
}

impl Checks {
    fn azure(&mut self, az: &Value, rules: &Value) -> Result<()> {
        for profile in items(&az["monitor"]["logprofiles"]) {
            let locations = items(&profile["locations"])
                .iter()
                .map(value)
                .collect::<BTreeSet<_>>();
            self.fail(
                "AZU-0032",
                profile,
                catalog(rules, "required_regions")?
                    .iter()
                    .any(|region| !locations.contains(region.as_str().unwrap_or_default())),
            )?;
            if managed(profile) {
                let retention = &profile["retentionpolicy"];
                if retention["enabled"]["value"] == true {
                    self.fail(
                        "AZU-0031",
                        &retention["days"],
                        number(&retention["days"])? < 365,
                    )?;
                } else {
                    self.enabled("AZU-0031", &retention["enabled"])?;
                }
                self.fail(
                    "AZU-0033",
                    profile,
                    ["Action", "Write", "Delete"].iter().any(|&category| {
                        !items(&profile["categories"])
                            .iter()
                            .any(|v| value(v) == category)
                    }),
                )?;
            }
        }
        for app in items(&az["appservice"]["functionapps"]) {
            self.enabled("AZU-0004", &app["httpsonly"])?;
        }
        for app in items(&az["appservice"]["services"]) {
            self.enabled("AZU-0001", &app["enableclientcert"])?;
            let identity = &app["identity"]["type"];
            self.fail(
                "AZU-0002",
                identity.get("value").map_or(app, |_| identity),
                value(identity).is_empty(),
            )?;
            let auth = &app["authentication"]["enabled"];
            self.fail(
                "AZU-0003",
                auth.get("value").map_or(app, |_| auth),
                auth["value"] != true,
            )?;
            self.enabled("AZU-0072", &app["httpsonly"])?;
            let site = &app["site"];
            let http = &site["enablehttp2"];
            self.fail(
                "AZU-0005",
                http.get("value").map_or(site, |_| http),
                http["value"] != true,
            )?;
            let tls = &site["minimumtlsversion"];
            self.fail("AZU-0006", tls, !matches!(value(tls), "1.2" | "1.3"))?;
            let ftp = &site["ftpsstate"];
            self.fail(
                "AZU-0071",
                ftp,
                !matches!(value(ftp), "FtpsOnly" | "Disabled"),
            )?;
            for (id, field, old) in [
                (
                    "AZU-0069",
                    "phpversion",
                    &["7.0", "7.1", "7.2", "7.3", "7.4", "8.0"][..],
                ),
                ("AZU-0070", "pythonversion", &["2.7", "3.7", "3.8"]),
            ] {
                let v = value(&site[field]);
                self.fail(
                    id,
                    &site[field],
                    old.iter().any(|prefix| {
                        v.strip_prefix(prefix)
                            .is_some_and(|s| s.is_empty() || s.starts_with('.'))
                    }),
                )?;
            }
        }
        for vm in items(&az["compute"]["linuxvirtualmachines"]) {
            self.enabled(
                "AZU-0039",
                &vm["osprofilelinuxconfig"]["disablepasswordauthentication"],
            )?;
            let machine = &vm["virtualmachine"];
            self.fail("AZU-0037", machine, machine["customdata"]["value"] == true)?;
            for nic in items(&machine["networkinterfaces"]) {
                self.fail("AZU-0068", nic, items(&nic["securitygroups"]).is_empty())?;
            }
        }
        let database = &az["database"];
        for kind in ["postgresqlservers", "mysqlservers", "mssqlservers"] {
            for db in items(&database[kind]) {
                let server = &db["server"];
                for rule in items(&server["firewallrules"]) {
                    let start = &rule["startip"];
                    let end = &rule["endip"];
                    self.fail(
                        "AZU-0029",
                        rule,
                        value(start) != value(end)
                            && (public(start, false)? || public(end, false)?),
                    )?;
                }
                let tls = &server["minimumtlsversion"];
                self.fail(
                    "AZU-0022",
                    &server["enablepublicnetworkaccess"],
                    server["enablepublicnetworkaccess"]["value"] == true,
                )?;
                if kind == "mssqlservers" {
                    self.fail("AZU-0026", server, !matches!(value(tls), "1.2" | "1.3"))?;
                    let policies = items(&db["extendedauditingpolicies"]);
                    self.fail("AZU-0027", db, managed(db) && policies.is_empty())?;
                    for p in policies {
                        let days = &p["retentionindays"];
                        let n = number(days)?;
                        self.fail("AZU-0025", days, n != 0 && n < 90)?;
                    }
                    for p in items(&db["securityalertpolicies"]) {
                        self.fail("AZU-0018", p, items(&p["emailaddresses"]).is_empty())?;
                        self.enabled("AZU-0023", &p["emailaccountadmins"])?;
                        if let Some(first) = items(&p["disabledalerts"]).first() {
                            self.fail("AZU-0028", first, true)?;
                        }
                    }
                } else {
                    self.enabled("AZU-0020", &server["enablesslenforcement"])?;
                    self.fail(
                        "AZU-0026",
                        server,
                        !matches!(value(tls), "TLS1_2" | "TLS1_3"),
                    )?;
                }
                if kind == "postgresqlservers" && managed(db) {
                    self.enabled("AZU-0019", &db["config"]["logconnections"])?;
                    self.enabled("AZU-0021", &db["config"]["connectionthrottling"])?;
                    self.enabled("AZU-0024", &db["config"]["logcheckpoints"])?;
                }
            }
        }
        for a in items(&az["storage"]["accounts"]) {
            for c in items(&a["containers"]) {
                self.fail(
                    "AZU-0007",
                    &c["publicaccess"],
                    value(&c["publicaccess"]) != "off",
                )?;
            }
            let networks = items(&a["networkrules"]);
            for r in networks {
                self.fail(
                    "AZU-0010",
                    r,
                    !items(&r["bypass"])
                        .iter()
                        .any(|b| value(b) == "AzureServices"),
                )?;
                self.fail(
                    "AZU-0012",
                    &r["allowbydefault"],
                    r["allowbydefault"]["value"] == true,
                )?;
            }
            if !managed(a) {
                continue;
            }
            self.fail("AZU-0012", a, networks.is_empty())?;
            let logging = &a["queueproperties"]["enablelogging"];
            if !items(&a["queues"]).is_empty() && logging["managed"] == true {
                self.enabled("AZU-0009", logging)?;
            }
            self.enabled("AZU-0057", logging)?;
            let days = &a["blobproperties"]["deleteretentionpolicy"]["days"];
            self.fail("AZU-0056", days, number(days)? == 0)?;
            let replication = &a["accountreplicationtype"];
            self.fail(
                "AZU-0058",
                replication,
                !matches!(value(replication), "GRS" | "RAGRS" | "GZRS" | "RAGZRS"),
            )?;
            for id in ["AZU-0008", "AZU-0059"] {
                self.enabled(id, &a["enforcehttps"])?;
            }
            let tls = &a["minimumtlsversion"];
            for id in ["AZU-0011", "AZU-0059"] {
                self.fail(id, tls, !matches!(value(tls), "TLS1_2" | "TLS1_3"))?;
            }
            let cmk = &a["customermanagedkey"];
            self.fail(
                "AZU-0060",
                cmk,
                !items(&a["containers"]).is_empty() && value(&cmk["keyvaultkeyid"]).is_empty(),
            )?;
            self.enabled("AZU-0061", &a["infrastructureencryptionenabled"])?;
        }
        for vault in items(&az["keyvault"]["vaults"]) {
            for key in items(&vault["keys"]) {
                self.fail(
                    "AZU-0014",
                    &key["expirydate"],
                    value(&key["expirydate"]) == "0001-01-01T00:00:00Z",
                )?;
            }
            for secret in items(&vault["secrets"]) {
                self.missing("AZU-0015", &secret["contenttype"])?;
                self.fail(
                    "AZU-0017",
                    &secret["expirydate"],
                    value(&secret["expirydate"]) == "0001-01-01T00:00:00Z",
                )?;
            }
            if !managed(vault) {
                continue;
            }
            let action = &vault["networkacls"]["defaultaction"];
            self.fail("AZU-0013", action, value(action) != "Deny")?;
            if vault["enablepurgeprotection"]["value"] == true {
                let days = &vault["softdeleteretentiondays"];
                self.fail("AZU-0016", days, !(7..=90).contains(&number(days)?))?;
            } else {
                self.enabled("AZU-0016", &vault["enablepurgeprotection"])?;
            }
        }
        for c in items(&az["container"]["kubernetesclusters"]) {
            self.enabled("AZU-0040", &c["addonprofile"]["omsagent"]["enabled"])?;
            self.fail(
                "AZU-0041",
                c,
                c["enableprivatecluster"]["value"] == false
                    && items(&c["apiserverauthorizedipranges"]).is_empty(),
            )?;
            self.enabled("AZU-0042", &c["rolebasedaccesscontrol"]["enabled"])?;
            self.missing("AZU-0043", &c["networkprofile"]["networkpolicy"])?;
            self.enabled("AZU-0065", &c["enableprivatecluster"])?;
            self.enabled("AZU-0066", &c["addonprofile"]["azurepolicy"]["enabled"])?;
            self.missing("AZU-0067", &c["diskencryptionsetid"])?;
        }
        for role in items(&az["authorization"]["roledefinitions"]) {
            let root = items(&role["assignablescopes"])
                .iter()
                .any(|s| value(s) == "/");
            for perm in items(&role["permissions"]) {
                let actions = items(&perm["actions"]);
                ensure!(actions.len() <= 1);
                for action in actions {
                    self.fail("AZU-0030", action, root && value(action).contains('*'))?;
                    self.fail(
                        "AZU-0052",
                        action,
                        matches!(
                            value(action),
                            "Microsoft.Authorization/roleDefinitions/write"
                                | "Microsoft.Authorization/*/Write"
                                | "Microsoft.Authorization/*"
                                | "*"
                        ),
                    )?;
                }
            }
        }
        for c in items(&az["securitycenter"]["contacts"]) {
            self.enabled("AZU-0044", &c["enablealertnotifications"])?;
            self.missing("AZU-0046", &c["phone"])?;
            self.missing("AZU-0062", &c["email"])?;
            self.enabled("AZU-0063", &c["enablealertnotifications"])?;
            self.enabled("AZU-0063", &c["enablealertstoadmins"])?;
        }
        for sg in items(&az["network"]["securitygroups"]) {
            for rule in items(&sg["rules"]) {
                if rule["allow"]["value"] != true {
                    continue;
                }
                if rule["outbound"]["value"] == true {
                    self.unrestricted("AZU-0051", &rule["destinationaddresses"])?;
                    continue;
                }
                let ips = &rule["sourceaddresses"];
                self.unrestricted("AZU-0047", ips)?;
                if value(&rule["protocol"]).eq_ignore_ascii_case("icmp") {
                    continue;
                }
                let mut ports = Vec::new();
                for p in items(&rule["destinationports"]) {
                    ports.push(port_range(p)?);
                }
                for (id, targets) in [
                    ("AZU-0050", &[22][..]),
                    ("AZU-0048", &[3389]),
                    (
                        "AZU-0074",
                        &[
                            20, 21, 23, 25, 53, 110, 135, 139, 143, 161, 389, 636, 993, 995, 1433,
                            1521, 3306, 5432, 6379,
                        ],
                    ),
                ] {
                    if ports.iter().any(|p| targets.iter().any(|t| p.contains(t))) {
                        self.unrestricted(id, ips)?;
                    }
                }
            }
        }
        for f in items(&az["network"]["networkwatcherflowlogs"]) {
            let policy = &f["retentionpolicy"];
            if policy["enabled"]["value"] == true {
                self.fail("AZU-0049", &policy["days"], number(&policy["days"])? < 90)?;
            } else {
                self.enabled("AZU-0049", &policy["enabled"])?;
            }
            self.enabled("AZU-0073", &f["enabled"])?;
        }
        for ni in items(&az["network"]["networkinterfaces"]) {
            self.fail(
                "AZU-0075",
                &ni["enableipforwarding"],
                ni["enableipforwarding"]["value"] == true,
            )?;
            self.fail(
                "AZU-0076",
                &ni["haspublicip"],
                ni["haspublicip"]["value"] == true,
            )?;
        }
        for s in items(&az["synapse"]["workspaces"]) {
            self.enabled("AZU-0034", &s["enablemanagedvirtualnetwork"])?;
        }
        for f in items(&az["datafactory"]["datafactories"]) {
            self.fail(
                "AZU-0035",
                &f["enablepublicnetwork"],
                f["enablepublicnetwork"]["value"] == true,
            )?;
        }
        for s in items(&az["datalake"]["stores"]) {
            self.enabled("AZU-0036", &s["enableencryption"])?;
        }
        for d in items(&az["compute"]["manageddisks"]) {
            self.enabled("AZU-0038", &d["encryption"]["enabled"])?;
        }
        for s in items(&az["securitycenter"]["subscriptions"]) {
            self.fail("AZU-0045", &s["tier"], value(&s["tier"]) == "Free")?;
        }
        Ok(())
    }

    fn google(&mut self, g: &Value) -> Result<()> {
        let meta = &g["compute"]["projectmetadata"];
        self.fail(
            "GCP-0042",
            meta,
            managed(meta) && meta["enableoslogin"]["value"] == false,
        )?;
        for provider in items(&g["iam"]["workloadidentitypoolproviders"]) {
            self.missing("GCP-0068", &provider["attributecondition"])?;
        }
        for project in items(&g["iam"]["projects"]) {
            let configs = items(&project["auditconfigs"]);
            if managed(project) {
                self.fail(
                    "GCP-0010",
                    &project["autocreatenetwork"],
                    project["autocreatenetwork"]["value"] == true,
                )?;
                self.fail("GCP-0079", project, configs.is_empty())?;
            }
            for config in configs {
                let service = &config["service"];
                self.fail(
                    "GCP-0079",
                    service,
                    managed(project) && value(service) != "allServices",
                )?;
                let logs = items(&config["auditlogconfigs"]);
                let missing = ["ADMIN_READ", "DATA_READ", "DATA_WRITE"]
                    .iter()
                    .any(|kind| !logs.iter().any(|log| value(&log["logtype"]) == *kind));
                self.fail("GCP-0079", config, managed(config) && missing)?;
            }
        }
        for db in items(&g["sql"]["instances"]) {
            let settings = &db["settings"];
            let ip = &settings["ipconfiguration"];
            for net in items(&ip["authorizednetworks"]) {
                self.fail("GCP-0017", &net["cidr"], public(&net["cidr"], false)?)?;
            }
            let ssl = value(&ip["sslmode"]);
            self.fail(
                "GCP-0015",
                ip,
                !(matches!(
                    ssl,
                    "ENCRYPTED_ONLY" | "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
                ) || ssl.is_empty() && ip["requiretls"]["value"] == true),
            )?;
            self.fail(
                "GCP-0017",
                &ip["enableipv4"],
                ip["enableipv4"]["value"] == true,
            )?;
            if db["isreplica"]["value"] == false {
                self.enabled("GCP-0024", &settings["backups"]["enabled"])?;
            }
            let f = &settings["flags"];
            match value(&db["databaseversion"]).split_once('_').map(|v| v.0) {
                Some("POSTGRES") => {
                    self.fail(
                        "GCP-0014",
                        &f["logtempfilesize"],
                        number(&f["logtempfilesize"])? != 0,
                    )?;
                    self.enabled("GCP-0016", &f["logconnections"])?;
                    self.fail(
                        "GCP-0018",
                        &f["logminmessages"],
                        matches!(value(&f["logminmessages"]), "FATAL" | "PANIC" | "LOG"),
                    )?;
                    self.enabled("GCP-0020", &f["loglockwaits"])?;
                    self.fail(
                        "GCP-0021",
                        &f["logmindurationstatement"],
                        number(&f["logmindurationstatement"])? != -1,
                    )?;
                    self.enabled("GCP-0022", &f["logdisconnections"])?;
                    self.enabled("GCP-0025", &f["logcheckpoints"])?;
                }
                Some("MYSQL") => self.fail(
                    "GCP-0026",
                    &f["localinfile"],
                    f["localinfile"]["value"] == true,
                )?,
                Some("SQLSERVER") => {
                    self.fail(
                        "GCP-0019",
                        &f["crossdbownershipchaining"],
                        f["crossdbownershipchaining"]["value"] == true,
                    )?;
                    self.fail(
                        "GCP-0023",
                        &f["containeddatabaseauthentication"],
                        f["containeddatabaseauthentication"]["value"] == true,
                    )?;
                }
                _ => {}
            }
        }
        for c in items(&g["gke"]["clusters"]).iter().filter(|c| managed(c)) {
            self.enabled("GCP-0049", &c["ipallocationpolicy"]["enabled"])?;
            let autopilot = c["enableautpilot"]["value"] == true;
            if autopilot || c["autoscaling"]["enabled"]["value"] == true {
                let sa = &c["autoscaling"]["autoprovisioningdefaults"]["serviceaccount"];
                self.fail(
                    "GCP-0050",
                    &c["nodeconfig"]["serviceaccount"],
                    value(sa).is_empty(),
                )?;
            } else if c["removedefaultnodepool"]["value"] != true {
                self.missing("GCP-0050", &c["nodeconfig"]["serviceaccount"])?;
            }
            let labels = &c["resourcelabels"];
            self.fail(
                "GCP-0051",
                labels,
                labels["value"].as_object().is_some_and(|o| o.is_empty()),
            )?;
            self.fail(
                "GCP-0052",
                &c["monitoringservice"],
                value(&c["monitoringservice"]) != "monitoring.googleapis.com/kubernetes",
            )?;
            self.fail(
                "GCP-0060",
                &c["loggingservice"],
                value(&c["loggingservice"]) != "logging.googleapis.com/kubernetes",
            )?;
            let networks = &c["masterauthorizednetworks"];
            self.enabled("GCP-0061", &networks["enabled"])?;
            for cidr in items(&networks["cidrs"]) {
                self.fail("GCP-0053", cidr, public(cidr, false)?)?;
            }
            self.enabled("GCP-0055", &c["enableshieldednodes"])?;
            if !autopilot && value(&c["datapathprovider"]) != "ADVANCED_DATAPATH" {
                self.enabled("GCP-0056", &c["networkpolicy"]["enabled"])?;
            }
            self.enabled("GCP-0059", &c["privatecluster"]["enableprivatenodes"])?;
            self.fail(
                "GCP-0062",
                &c["enablelegacyabac"],
                c["enablelegacyabac"]["value"] == true,
            )?;
            let auth = &c["masterauth"];
            let cert = &auth["clientcertificate"]["issuecertificate"];
            if cert["value"] == true {
                self.fail("GCP-0064", cert, true)?;
            } else {
                self.fail(
                    "GCP-0064",
                    &auth["username"],
                    !value(&auth["username"]).is_empty(),
                )?;
            }
            let pools = items(&c["nodepools"]);
            self.node(
                &c["nodeconfig"],
                false,
                !pools.iter().any(|p| p["nodeconfig"] == c["nodeconfig"]),
            )?;
            for pool in pools {
                self.node(&pool["nodeconfig"], true, true)?;
                if !autopilot {
                    self.missing("GCP-0050", &pool["nodeconfig"]["serviceaccount"])?;
                }
                self.enabled("GCP-0058", &pool["management"]["enableautoupgrade"])?;
                self.enabled("GCP-0063", &pool["management"]["enableautorepair"])?;
            }
        }
        let buckets = items(&g["storage"]["buckets"]);
        let sinks: BTreeSet<_> = buckets
            .iter()
            .filter(|b| managed(b))
            .map(|b| value(&b["logging"]["logbucket"]))
            .collect();
        for b in buckets.iter().filter(|b| managed(b)) {
            let members = items(&b["members"]).iter().map(|member| &member["member"]);
            let bindings = items(&b["bindings"])
                .iter()
                .flat_map(|binding| items(&binding["members"]));
            for m in members.chain(bindings) {
                self.fail(
                    "GCP-0001",
                    m,
                    matches!(value(m), "allUsers" | "allAuthenticatedUsers"),
                )?;
            }
            self.enabled("GCP-0002", &b["enableuniformbucketlevelaccess"])?;
            self.missing("GCP-0066", &b["encryption"]["defaultkmskeyname"])?;
            if !sinks.contains(value(&b["name"])) {
                self.missing("GCP-0077", &b["logging"]["logbucket"])?;
            }
            self.enabled("GCP-0078", &b["versioning"]["enabled"])?;
        }
        for (level, default, impersonation) in [
            ("folders", "GCP-0004", "GCP-0005"),
            ("projects", "GCP-0006", "GCP-0011"),
            ("organizations", "GCP-0008", "GCP-0009"),
        ] {
            for parent in items(&g["iam"][level]) {
                for entry in items(&parent["members"]).iter().filter(|e| managed(e)) {
                    let member = &entry["member"];
                    let name = value(member);
                    let role = &entry["role"];
                    self.fail(
                        default,
                        &entry["defaultserviceaccount"],
                        entry["defaultserviceaccount"]["value"] == true,
                    )?;
                    self.fail(
                        default,
                        member,
                        name.ends_with("-compute@developer.gserviceaccount.com")
                            || name.ends_with("@appspot.gserviceaccount.com"),
                    )?;
                    self.fail(
                        impersonation,
                        role,
                        matches!(
                            value(role),
                            "roles/iam.serviceAccountUser" | "roles/iam.serviceAccountTokenCreator"
                        ),
                    )?;
                    self.fail(
                        "GCP-0007",
                        role,
                        name.starts_with("serviceAccount:")
                            && (matches!(value(role), "roles/owner" | "roles/editor")
                                || value(role).to_ascii_lowercase().ends_with("admin")),
                    )?;
                    if let Some(user) = name.strip_prefix("user:") {
                        self.fail("GCP-0003", member, true)?;
                        let domain = user
                            .split(':')
                            .next()
                            .and_then(|email| email.split('@').nth(1));
                        self.fail(
                            "GCP-0069",
                            member,
                            matches!(
                                domain,
                                Some(
                                    "gmail.com"
                                        | "yahoo.com"
                                        | "hotmail.com"
                                        | "outlook.com"
                                        | "aol.com"
                                        | "icloud.com"
                                        | "protonmail.com"
                                        | "mail.com"
                                        | "zoho.com"
                                )
                            ),
                        )?;
                    }
                }
            }
        }
        for zone in items(&g["dns"]["managedzones"]) {
            let dns = &zone["dnssec"];
            for spec in items(&dns["defaultkeyspecs"]) {
                self.fail(
                    "GCP-0012",
                    &spec["algorithm"],
                    value(&spec["algorithm"]) == "rsasha1",
                )?;
            }
            if value(&zone["visibility"]) != "private" {
                self.enabled("GCP-0013", &dns["enabled"])?;
            }
        }
        let compute = &g["compute"];
        for v in items(&compute["networks"]) {
            let fw = &v["firewall"];
            let untagged =
                items(&fw["sourcetags"]).is_empty() && items(&fw["targettags"]).is_empty();
            for (direction, ingress) in [("ingressrules", true), ("egressrules", false)] {
                let rules = items(&fw[direction]);
                ensure!(rules.len() <= 1);
                for rule in rules {
                    let r = &rule["firewallrule"];
                    let protocol = value(&r["protocol"]).to_ascii_lowercase();
                    let all = matches!(protocol.as_str(), "-1" | "all");
                    let mut wide = all || r["ports"].is_null();
                    let mut ssh = false;
                    let mut rdp = false;
                    for p in items(&r["ports"]) {
                        let range = port_range(p)?;
                        if ingress {
                            self.fail(
                                "GCP-0074",
                                p,
                                range.end().saturating_sub(*range.start()) > 30,
                            )?;
                        }
                        wide |= range == (0..=65535);
                        ssh |= range.contains(&22);
                        rdp |= range.contains(&3389);
                    }
                    if r["isallow"]["value"] != true || r["enforced"]["value"] != true {
                        continue;
                    }
                    self.fail("GCP-0072", rule, wide)?;
                    if !ingress {
                        self.unrestricted("GCP-0035", &rule["destinationranges"])?;
                        continue;
                    }
                    let ips = &rule["sourceranges"];
                    self.fail(
                        "GCP-0073",
                        rule,
                        items(ips)
                            .iter()
                            .any(|ip| all_ips(ip) || value(ip) == "10.128.0.0/9"),
                    )?;
                    if untagged {
                        self.unrestricted("GCP-0027", ips)?;
                        if rdp && value(&r["protocol"]) == "tcp" {
                            self.unrestricted("GCP-0070", ips)?;
                        }
                    }
                    if ssh && (all || matches!(protocol.as_str(), "tcp" | "6")) {
                        self.unrestricted("GCP-0071", ips)?;
                    }
                }
            }
            for s in items(&v["subnetworks"]) {
                self.enabled("GCP-0075", &s["privateipgoogleaccess"])?;
                if !matches!(
                    value(&s["purpose"]),
                    "REGIONAL_MANAGED_PROXY" | "GLOBAL_MANAGED_PROXY"
                ) {
                    self.enabled("GCP-0029", &s["enableflowlogs"])?;
                    self.enabled("GCP-0076", &s["enableflowlogs"])?;
                }
            }
        }
        for vm in items(&compute["instances"]) {
            let shield = &vm["shieldedvm"];
            self.enabled("GCP-0041", &shield["vtpmenabled"])?;
            self.enabled("GCP-0045", &shield["integritymonitoringenabled"])?;
            self.enabled("GCP-0067", &shield["securebootenabled"])?;
            self.enabled("GCP-0030", &vm["enableprojectsshkeyblocking"])?;
            self.enabled("GCP-0036", &vm["osloginenabled"])?;
            self.fail(
                "GCP-0032",
                &vm["enableserialport"],
                vm["enableserialport"]["value"] == true,
            )?;
            self.fail(
                "GCP-0043",
                &vm["canipforward"],
                vm["canipforward"]["value"] == true,
            )?;
            let account = &vm["serviceaccount"]["isdefault"];
            self.fail("GCP-0044", account, account["value"] == true)?;
            for net in items(&vm["networkinterfaces"]) {
                self.fail(
                    "GCP-0031",
                    &net["haspublicip"],
                    net["haspublicip"]["value"] == true,
                )?;
            }
            for disk in items(&vm["bootdisks"])
                .iter()
                .chain(items(&vm["attacheddisks"]))
            {
                self.disk("GCP-0033", disk)?;
            }
        }
        for disk in items(&compute["disks"]) {
            self.disk("GCP-0034", disk)?;
        }
        for policy in items(&compute["sslpolicies"]) {
            let tls = &policy["minimumtlsversion"];
            self.fail(
                "GCP-0039",
                tls,
                !matches!(value(tls), "TLS_1_2" | "TLS_1_3"),
            )?;
        }
        for dataset in items(&g["bigquery"]["datasets"]) {
            for grant in items(&dataset["accessgrants"]) {
                self.fail(
                    "GCP-0046",
                    &grant["specialgroup"],
                    value(&grant["specialgroup"]) == "allAuthenticatedUsers",
                )?;
            }
        }
        for ring in items(&g["kms"]["keyrings"]) {
            for k in items(&ring["keys"]) {
                let period = &k["rotationperiodseconds"];
                self.fail("GCP-0065", period, number(period)? > 7776000)?;
            }
        }
        Ok(())
    }

    fn node(&mut self, config: &Value, pool: bool, check_metadata: bool) -> Result<()> {
        let image = &config["imagetype"];
        let name = value(image).to_ascii_lowercase();
        self.fail(
            "GCP-0054",
            image,
            (pool || !name.is_empty()) && !matches!(name.as_str(), "cos" | "cos_containerd"),
        )?;
        if !check_metadata {
            return Ok(());
        }
        let meta = &config["workloadmetadataconfig"]["nodemetadata"];
        self.fail(
            "GCP-0057",
            meta,
            matches!(
                value(meta),
                "UNSPECIFIED" | "EXPOSE" | "MODE_UNSPECIFIED" | "GCE_METADATA"
            ),
        )
    }

    fn disk(&mut self, id: &'static str, disk: &Value) -> Result<()> {
        self.missing(id, &disk["encryption"]["kmskeylink"])?;
        let key = &disk["encryption"]["rawkey"];
        self.fail("GCP-0037", key, !value(key).is_empty())
    }

    fn other(&mut self, state: &Value, rules: &Value) -> Result<()> {
        for vm in items(&state["cloudstack"]["compute"]["instances"]) {
            self.fail(
                "CLDSTK-0001",
                &vm["userdata"],
                vm["userdata"]["value"] == true,
            )?;
        }
        let digital = &state["digitalocean"];
        let compute = &digital["compute"];
        for fw in items(&compute["firewalls"]) {
            for rule in items(&fw["inboundrules"]) {
                self.unrestricted("DIG-0001", &rule["sourceaddresses"])?;
            }
            for rule in items(&fw["outboundrules"]) {
                self.unrestricted("DIG-0003", &rule["destinationaddresses"])?;
            }
        }
        for lb in items(&compute["loadbalancers"]) {
            if lb["redirecthttptohttps"]["value"] == false {
                for rule in items(&lb["forwardingrules"]) {
                    self.fail(
                        "DIG-0002",
                        &rule["entryprotocol"],
                        value(&rule["entryprotocol"]) == "http",
                    )?;
                }
            }
        }
        for vm in items(&compute["droplets"]) {
            self.fail("DIG-0004", vm, items(&vm["sshkeys"]).is_empty())?;
        }
        for c in items(&compute["kubernetesclusters"]) {
            self.enabled("DIG-0005", &c["surgeupgrade"])?;
            self.enabled("DIG-0008", &c["autoupgrade"])?;
        }
        for b in items(&digital["spaces"]["buckets"]) {
            self.fail("DIG-0006", &b["acl"], value(&b["acl"]) == "public-read")?;
            self.enabled("DIG-0007", &b["versioning"]["enabled"])?;
            self.fail(
                "DIG-0009",
                &b["forcedestroy"],
                b["forcedestroy"]["value"] == true,
            )?;
        }
        for policy in items(&state["kubernetes"]["networkpolicies"]) {
            self.unrestricted("KUBE-0001", &policy["spec"]["ingress"]["sourcecidrs"])?;
            self.unrestricted("KUBE-0002", &policy["spec"]["egress"]["destinationcidrs"])?;
        }
        for ip in items(&state["oracle"]["compute"]["addressreservations"]) {
            self.fail(
                "OCI-0001",
                &ip["pool"],
                value(&ip["pool"]) == "public-ippool",
            )?;
        }
        for vm in items(&state["openstack"]["compute"]["instances"]) {
            self.fail(
                "OPNSTK-0001",
                &vm["adminpassword"],
                !value(&vm["adminpassword"]).is_empty(),
            )?;
        }
        for sg in items(&state["openstack"]["networking"]["securitygroups"]) {
            if managed(sg) {
                self.missing("OPNSTK-0005", &sg["description"])?;
            }
            for rule in items(&sg["rules"]) {
                let id = if rule["isingress"]["value"] == true {
                    "OPNSTK-0003"
                } else {
                    "OPNSTK-0004"
                };
                self.fail(id, &rule["cidr"], public(&rule["cidr"], true)?)?;
            }
        }
        for rule in items(&state["openstack"]["compute"]["firewall"]["allowrules"]) {
            if rule["enabled"]["value"] == true {
                for key in ["source", "destination"] {
                    if value(&rule[key]).is_empty() {
                        self.fail("OPNSTK-0002", rule, true)?;
                    } else {
                        self.fail("OPNSTK-0002", &rule[key], public(&rule[key], false)?)?;
                    }
                }
            }
        }
        let git = &state["github"];
        for repo in items(&git["repositories"]) {
            self.fail("GIT-0001", &repo["public"], repo["public"]["value"] == true)?;
            if repo["archived"]["value"] == false {
                self.enabled("GIT-0003", &repo["vulnerabilityalerts"])?;
            }
        }
        for secret in items(&git["environmentsecrets"]) {
            self.fail(
                "GIT-0002",
                &secret["plaintextvalue"],
                !value(&secret["plaintextvalue"]).is_empty(),
            )?;
        }
        for rule in items(&git["branchprotections"]) {
            self.enabled("GIT-0004", &rule["requiresignedcommits"])?;
        }
        let nif = &state["nifcloud"];
        for cert in items(&nif["sslcertificate"]["servercertificates"]) {
            use time::{OffsetDateTime, format_description::well_known::Rfc3339};
            let expiry = OffsetDateTime::parse(value(&cert["expiration"]), &Rfc3339)?;
            // OPA's nanosecond parser rejects dates outside i64, including unresolved year 1.
            self.fail(
                "NIF-0006",
                cert,
                i64::try_from(expiry.unix_timestamp_nanos()).is_ok()
                    && expiry <= OffsetDateTime::now_utc(),
            )?;
        }
        let network = &nif["network"];
        for lb in items(&network["elasticloadbalancers"]) {
            let mut public = false;
            for interface in items(&lb["networkinterfaces"]) {
                let id = &interface["networkid"];
                self.fail("NIF-0019", id, value(id) == "net-COMMON_PRIVATE")?;
                public |=
                    value(id) == "net-COMMON_GLOBAL" && interface["isvipnetwork"]["value"] != false;
            }
            for listener in items(&lb["listeners"]) {
                let protocol = &listener["protocol"];
                self.fail("NIF-0021", protocol, public && value(protocol) == "HTTP")?;
            }
        }
        for lb in items(&network["loadbalancers"]) {
            for listener in items(&lb["listeners"]) {
                let protocol = &listener["protocol"];
                let tls = &listener["tlspolicy"];
                self.fail("NIF-0021", protocol, value(protocol) == "HTTP")?;
                self.fail(
                    "NIF-0020",
                    tls,
                    value(protocol) == "HTTPS"
                        && catalog(rules, "outdated_sslpolicies")?.contains(&tls["value"]),
                )?;
            }
        }
        for sg in items(&nif["computing"]["securitygroups"]) {
            self.fail(
                "NIF-0002",
                &sg["description"],
                managed(sg) && undescribed(sg),
            )?;
            for rule in items(&sg["ingressrules"]) {
                self.fail("NIF-0001", &rule["cidr"], all_ips(&rule["cidr"]))?;
            }
            for rule in items(&sg["ingressrules"])
                .iter()
                .chain(items(&sg["egressrules"]))
            {
                if managed(rule) {
                    self.missing("NIF-0003", &rule["description"])?;
                }
            }
        }
        for record in items(&nif["dns"]["records"]) {
            self.fail(
                "NIF-0007",
                record,
                value(&record["type"]) == "TXT"
                    && value(&record["record"]).starts_with("nifty-dns-verify="),
            )?;
        }
        for (groups, cidr, desc) in [
            (&nif["nas"]["nassecuritygroups"], "NIF-0014", "NIF-0015"),
            (&nif["rdb"]["dbsecuritygroups"], "NIF-0011", "NIF-0012"),
        ] {
            for sg in items(groups) {
                self.fail(desc, &sg["description"], managed(sg) && undescribed(sg))?;
                self.unrestricted(cidr, &sg["cidrs"])?;
            }
        }
        for (objects, group, network) in [
            (&nif["computing"]["instances"], "NIF-0004", "NIF-0005"),
            (&nif["network"]["routers"], "NIF-0016", "NIF-0017"),
        ] {
            for o in items(objects) {
                self.missing(group, &o["securitygroup"])?;
                for ni in items(&o["networkinterfaces"]) {
                    self.fail(
                        network,
                        &ni["networkid"],
                        value(&ni["networkid"]) == "net-COMMON_PRIVATE",
                    )?;
                }
            }
        }
        for db in items(&nif["rdb"]["dbinstances"]) {
            self.fail(
                "NIF-0008",
                &db["publicaccess"],
                db["publicaccess"]["value"] == true,
            )?;
            self.fail(
                "NIF-0009",
                &db["backupretentionperioddays"],
                number(&db["backupretentionperioddays"])? < 2,
            )?;
            self.fail(
                "NIF-0010",
                &db["networkid"],
                value(&db["networkid"]) == "net-COMMON_PRIVATE",
            )?;
        }
        for nas in items(&nif["nas"]["nasinstances"]) {
            self.fail(
                "NIF-0013",
                &nas["networkid"],
                value(&nas["networkid"]) == "net-COMMON_PRIVATE",
            )?;
        }
        for gateway in items(&nif["network"]["vpngateways"]) {
            self.missing("NIF-0018", &gateway["securitygroup"])?;
        }
        Ok(())
    }
}

#[test]
fn bucket_access_requires_both_actions_and_a_wildcard_in_one_statement() {
    let mut statement =
        serde_json::json!({"Effect":"Allow","Action":["s3:Get*","s3:Put*"],"Resource":"*"});
    let hits = |statement: &Value| {
        let doc = serde_json::json!({"Statement":[statement]}).to_string();
        let field = serde_json::json!({"value":doc,"filepath":"iam.tf","resource":"aws_iam_policy.test","startline":7});
        let mut checks = Checks::default();
        checks.iam_policy(&field, false).unwrap();
        checks.0
    };
    let expected = [("iam.tf".into(), "AWS-0346", "aws_iam_policy.test".into(), 7)];
    assert_eq!(hits(&statement), expected);
    statement["Resource"] = serde_json::json!(["*"]);
    assert_eq!(hits(&statement), expected);
    statement["Resource"] = serde_json::json!(["arn:aws:s3:::example/*"]);
    assert!(hits(&statement).is_empty());
    statement["Resource"] = "*".into();
    statement["Effect"] = "Deny".into();
    assert!(hits(&statement).is_empty());
    statement["Effect"] = "Allow".into();
    statement["Action"] = serde_json::json!(["s3:Put*"]);
    assert!(hits(&statement).is_empty());
}

pub(super) fn checks(state: &Value, rules: &Value) -> Result<Vec<Hit>> {
    run(state, rules, Checks::default())
}

/// The cloud checks on a CloudFormation template's state. A cause without a location is
/// reported for the template, unlocated.
pub(super) fn template_checks(state: &Value, rules: &Value, path: &str) -> Result<Vec<Hit>> {
    let mut hits = run(state, rules, Checks(Vec::new(), true))?;
    for hit in &mut hits {
        if hit.0.is_empty() {
            hit.0 = path.into();
        }
    }
    hits.sort_unstable();
    // Trivy keeps one of identical results; unlocated ones only differ by message, and the
    // checks that report them have fixed messages.
    hits.dedup_by(|a, b| a.3 == 0 && a == b);
    Ok(hits)
}

fn run(state: &Value, rules: &Value, mut checks: Checks) -> Result<Vec<Hit>> {
    checks.aws(&state["aws"], rules)?;
    checks.azure(&state["azure"], rules)?;
    checks.google(&state["google"])?;
    checks.other(state, rules)?;
    checks.0.sort_unstable();
    Ok(checks.0)
}
