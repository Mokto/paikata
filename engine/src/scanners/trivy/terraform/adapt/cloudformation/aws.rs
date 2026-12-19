//! The AWS adapters from `pkg/iac/adapters/cloudformation/aws`, for the resource types in
//! `SUPPORTED`. Only the fields the native checks read are produced.

use super::super::{Meta, list};
use super::{P, Resource, Template, V, give_up};
use serde_json::{Value as J, json};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const SUPPORTED: &[&str] = &[
    "AWS::AutoScaling::LaunchConfiguration",
    "AWS::DAX::Cluster",
    "AWS::DynamoDB::Table",
    "AWS::EC2::FlowLog",
    "AWS::EC2::Instance",
    "AWS::EC2::LaunchTemplate",
    "AWS::EC2::NetworkAcl",
    "AWS::EC2::NetworkAclEntry",
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::SecurityGroupEgress",
    "AWS::EC2::SecurityGroupIngress",
    "AWS::EC2::Subnet",
    "AWS::EC2::VPC",
    "AWS::EC2::Volume",
    "AWS::EFS::FileSystem",
    "AWS::ElasticLoadBalancingV2::Listener",
    "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::IAM::AccessKey",
    "AWS::IAM::Group",
    "AWS::IAM::Policy",
    "AWS::IAM::Role",
    "AWS::IAM::User",
    "AWS::Lambda::Function",
    "AWS::Lambda::Permission",
    "AWS::Logs::LogGroup",
    "AWS::S3::Bucket",
    "AWS::S3::BucketPolicy",
    "AWS::SNS::Topic",
    "AWS::SecretsManager::Secret",
    "AWS::SQS::Queue",
    "AWS::SQS::QueuePolicy",
];

pub(super) fn adapt(t: &Template) -> J {
    json!({
        "cloudwatch": {"loggroups": log_groups(t)},
        "dynamodb": dynamodb(t),
        "efs": {"filesystems": by_type(t, "AWS::EFS::FileSystem", |r| vec![("encrypted", t.r_bool(r, "Encrypted", false))])},
        "elb": {"loadbalancers": load_balancers(t)},
        "ssm": {"secrets": by_type(t, "AWS::SecretsManager::Secret", |r| vec![("kmskeyid", t.r_string(r, "KmsKeyId", ""))])},
        "ec2": ec2(t),
        "iam": iam(t),
        "lambda": {"functions": lambda(t)},
        "s3": {"buckets": s3(t)},
        "sns": {"topics": sns(t)},
        "sqs": {"queues": sqs(t)},
    })
}

/// IsNotNil: present and resolved.
fn present(p: &P) -> bool {
    !p.unresolved && !p.is_nil()
}

fn resolved_string(t: &Template, p: &P) -> Option<String> {
    let r = t.resolve(p);
    match r.v {
        V::Str(s) if !r.unresolved => Some(s),
        _ => None,
    }
}

// ---- iam ----

/// One inline policy, or `None` when iamgo can't parse it and Trivy skips it.
fn policy(t: &Template, name: J, doc: &P, meta: Meta) -> Option<J> {
    if doc.is_nil() {
        return None;
    }
    let parsed = t.document(doc, &t.text)?;
    Some(meta.obj([
        ("name", name),
        ("document", parsed.rego(&meta)),
        ("builtin", meta.val(false)),
    ]))
}

fn inline_policies(t: &Template, prop: &P) -> J {
    let mut out = Vec::new();
    for p in t.as_list(prop) {
        let Some(doc) = t.property(&p, "PolicyDocument") else {
            continue;
        };
        let name = t.p_string(&p, "PolicyName", "");
        if let Some(policy) = policy(t, name, &doc, t.meta(&doc)) {
            out.push(policy);
        }
    }
    list(out)
}

fn iam(t: &Template) -> J {
    let principals = |typ: &str, name: &str| -> Vec<J> {
        t.by_type(typ)
            .map(|r| {
                let name = t.r_string(r, name, "");
                if name["value"] == "root" {
                    // Root last-access evidence (AWS-0140) isn't modelled natively.
                    give_up();
                }
                t.resource_meta(r).obj([
                    ("name", name),
                    (
                        "policies",
                        inline_policies(t, &t.resource_property(r, "Policies")),
                    ),
                ])
            })
            .collect()
    };
    let mut managed = Vec::new();
    for r in t.by_type("AWS::IAM::Policy") {
        let meta = t.resource_meta(r);
        let doc = t.resource_property(r, "PolicyDocument");
        let parsed = if present(&doc) {
            match t.document(&doc, &t.text) {
                Some(d) => d,
                None => continue,
            }
        } else {
            Default::default()
        };
        managed.push(meta.obj([
            ("name", t.r_string(r, "PolicyName", "")),
            ("document", parsed.rego(&meta)),
            ("builtin", meta.val(false)),
        ]));
    }
    json!({
        "groups": list(principals("AWS::IAM::Group", "GroupName")),
        "users": list(principals("AWS::IAM::User", "UserName")),
        "roles": list(principals("AWS::IAM::Role", "RoleName")),
        "policies": list(managed),
    })
}

// ---- ec2 ----

fn metadata_options(t: &Template, r: &Resource, opts: Option<&P>) -> J {
    match opts.filter(|o| present(o)) {
        Some(o) => t.meta(o).obj([
            ("httptokens", t.p_string(o, "HttpTokens", "optional")),
            ("httpendpoint", t.p_string(o, "HttpEndpoint", "enabled")),
        ]),
        None => {
            let m = t.resource_meta(r);
            m.obj([
                ("httptokens", m.val("optional")),
                ("httpendpoint", m.val("enabled")),
            ])
        }
    }
}

fn block_devices(t: &Template, r: &Resource) -> Vec<J> {
    let devices = t.resource_property(r, "BlockDeviceMappings");
    if devices.is_nil() {
        return Vec::new();
    }
    t.as_list(&devices)
        .iter()
        .map(|d| {
            t.meta(d)
                .obj([("encrypted", t.p_bool(d, "Ebs.Encrypted", false))])
        })
        .collect()
}

/// Root and further block devices: the first mapping is the root.
fn split_devices(mut devices: Vec<J>) -> (Option<J>, Vec<J>) {
    if devices.is_empty() {
        return (None, devices);
    }
    let root = devices.remove(0);
    (Some(root), devices)
}

fn launch_template(t: &Template, r: &Resource) -> (J, J) {
    let m = t.resource_meta(r);
    let mut options = metadata_options(t, r, None);
    let mut user_data = m.val("");
    let mut root = None;
    let mut ebs = Vec::new();
    let data = t.resource_property(r, "LaunchTemplateData");
    if present(&data) {
        if let Some(opts) = t.property(&data, "MetadataOptions")
            && present(&opts)
        {
            options = metadata_options(t, r, Some(&opts));
        }
        user_data = t.p_string(&data, "UserData", "");
        (root, ebs) = split_devices(block_devices(t, r));
    }
    let instance = m.obj([
        ("metadataoptions", options),
        ("userdata", user_data),
        ("rootblockdevice", root.unwrap_or(J::Null)),
        ("ebsblockdevices", list(ebs)),
    ]);
    (t.r_string(r, "LaunchTemplateName", ""), instance)
}

fn related_template<'a>(t: &'a Template, r: &Resource) -> Option<&'a Resource> {
    let by_name = t.resource_property(r, "LaunchTemplate.LaunchTemplateName");
    if let Some(name) = resolved_string(t, &by_name)
        && let Some(found) = t.by_type("AWS::EC2::LaunchTemplate").find(|lt| {
            resolved_string(t, &t.resource_property(lt, "LaunchTemplateName"))
                .is_some_and(|n| n == name)
        })
    {
        return Some(found);
    }
    let by_id = t.resource_property(r, "LaunchTemplate.LaunchTemplateId");
    let id = resolved_string(t, &by_id)?;
    t.resources.get(&id)
}

fn security_rule(t: &Template, x: Rule) -> J {
    let (meta, description, cidr4, cidr6, from, to, protocol) = match x {
        Rule::Resource(r) => (
            t.resource_meta(r),
            t.r_string(r, "Description", ""),
            t.resource_property(r, "CidrIp"),
            t.resource_property(r, "CidrIpv6"),
            t.resource_property(r, "FromPort"),
            t.resource_property(r, "ToPort"),
            t.resource_property(r, "IpProtocol"),
        ),
        Rule::Property(p) => {
            let get = |name| t.property(p, name).unwrap_or_else(P::nil);
            (
                t.meta(p),
                t.p_string(p, "Description", ""),
                get("CidrIp"),
                get("CidrIpv6"),
                get("FromPort"),
                get("ToPort"),
                get("IpProtocol"),
            )
        }
    };
    let cidrs: Vec<J> = [cidr4, cidr6]
        .iter()
        .filter_map(|c| {
            let s = resolved_string(t, c)?;
            (!s.is_empty()).then(|| t.meta(c).val(s))
        })
        .collect();
    meta.obj([
        ("description", description),
        ("cidrs", list(cidrs)),
        (
            "fromport",
            t.convert_int(&from).unwrap_or_else(|| meta.val(-1)),
        ),
        ("toport", t.convert_int(&to).unwrap_or_else(|| meta.val(-1))),
        ("protocol", t.convert_string(&protocol).unwrap_or(J::Null)),
    ])
}

enum Rule<'a> {
    Resource(&'a Resource),
    Property(&'a P),
}

fn ec2(t: &Template) -> J {
    let configurations: Vec<J> = t
        .by_type("AWS::AutoScaling::LaunchConfiguration")
        .map(|r| {
            let opts = t.resource_property(r, "MetadataOptions");
            let (root, ebs) = split_devices(block_devices(t, r));
            t.resource_meta(r).obj([
                ("name", t.r_string(r, "LaunchConfigurationName", "")),
                (
                    "associatepublicip",
                    t.r_bool(r, "AssociatePublicIpAddress", false),
                ),
                ("metadataoptions", metadata_options(t, r, Some(&opts))),
                ("userdata", t.r_string(r, "UserData", "")),
                ("rootblockdevice", root.unwrap_or(J::Null)),
                ("ebsblockdevices", list(ebs)),
            ])
        })
        .collect();
    let templates: Vec<J> = t
        .by_type("AWS::EC2::LaunchTemplate")
        .map(|r| {
            let (name, instance) = launch_template(t, r);
            t.resource_meta(r)
                .obj([("name", name), ("instance", instance)])
        })
        .collect();
    let instances: Vec<J> = t
        .by_type("AWS::EC2::Instance")
        .map(|r| {
            let m = t.resource_meta(r);
            let mut instance = match related_template(t, r) {
                Some(lt) => launch_template(t, lt).1,
                None => {
                    let opts = t.resource_property(r, "MetadataOptions");
                    m.obj([
                        ("metadataoptions", metadata_options(t, r, Some(&opts))),
                        ("userdata", t.r_string(r, "UserData", "")),
                    ])
                }
            };
            if instance["rootblockdevice"].is_null() {
                instance["rootblockdevice"] = m.obj([("encrypted", m.val(false))]);
            }
            let (root, ebs) = split_devices(block_devices(t, r));
            if let Some(root) = root {
                instance["rootblockdevice"] = root;
            }
            if !ebs.is_empty() {
                let mut all = instance["ebsblockdevices"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                all.extend(ebs);
                instance["ebsblockdevices"] = J::Array(all);
            }
            instance
        })
        .collect();

    let mut groups: BTreeMap<&str, J> = BTreeMap::new();
    for r in t.by_type("AWS::EC2::SecurityGroup") {
        let rules = |name| -> J {
            let prop = t.resource_property(r, name);
            let V::List(items) = &prop.v else {
                return J::Null;
            };
            if prop.unresolved {
                return J::Null;
            }
            list(
                items
                    .iter()
                    .map(|i| security_rule(t, Rule::Property(i)))
                    .collect(),
            )
        };
        let m = t.resource_meta(r);
        let name = t.r_string(r, "GroupName", "");
        let default = name["unresolvable"] != true && name["value"] == "default";
        groups.insert(
            &r.id,
            m.obj([
                ("description", t.r_string(r, "GroupDescription", "")),
                ("ingressrules", rules("SecurityGroupIngress")),
                ("egressrules", rules("SecurityGroupEgress")),
                ("isdefault", m.val(default)),
            ]),
        );
    }
    for (typ, key) in [
        ("AWS::EC2::SecurityGroupIngress", "ingressrules"),
        ("AWS::EC2::SecurityGroupEgress", "egressrules"),
    ] {
        for r in t.by_type(typ) {
            let id = t.as_string(&t.resource_property(r, "GroupId"));
            if let Some(group) = groups.get_mut(id.as_str()) {
                let mut all = group[key].as_array().cloned().unwrap_or_default();
                all.push(security_rule(t, Rule::Resource(r)));
                group[key] = J::Array(all);
            }
        }
    }

    let acls: Vec<J> = t
        .by_type("AWS::EC2::NetworkAcl")
        .map(|acl| {
            let rules: Vec<J> = t
                .by_type("AWS::EC2::NetworkAclEntry")
                .filter(|e| {
                    resolved_string(t, &t.resource_property(e, "NetworkAclId"))
                        .is_some_and(|id| id == *acl.id)
                })
                .map(|e| {
                    let m = t.resource_meta(e);
                    let egress = t.resource_property(e, "Egress");
                    let kind = match (&egress.v, egress.unresolved) {
                        (V::Bool(b), false) => {
                            t.meta(&egress).val(if *b { "egress" } else { "ingress" })
                        }
                        _ => m.val("ingress"),
                    };
                    let action = match resolved_string(t, &t.resource_property(e, "RuleAction")) {
                        Some(a) => {
                            let p = t.resource_property(e, "RuleAction");
                            t.meta(&p).val(if a == "allow" { "allow" } else { "deny" })
                        }
                        None => m.val("allow"),
                    };
                    let protocol = t.resource_property(e, "Protocol");
                    let protocol = match (&protocol.v, protocol.unresolved) {
                        (V::Int(i), false) => t.meta(&protocol).val(i.to_string()),
                        _ => J::Null,
                    };
                    let mut cidrs = Vec::new();
                    for name in ["CidrBlock", "Ipv6CidrBlock"] {
                        let c = t.resource_property(e, name);
                        if let Some(s) = resolved_string(t, &c) {
                            cidrs.push(t.meta(&c).val(s));
                        }
                    }
                    let range = t.resource_property(e, "PortRange");
                    let port = |name| {
                        t.property(&range, name)
                            .and_then(|p| t.convert_int(&p))
                            .unwrap_or_else(|| m.val(-1))
                    };
                    m.obj([
                        ("type", kind),
                        ("action", action),
                        ("protocol", protocol),
                        ("cidrs", list(cidrs)),
                        ("fromport", port("From")),
                        ("toport", port("To")),
                    ])
                })
                .collect();
            let m = t.resource_meta(acl);
            m.obj([("rules", list(rules)), ("isdefaultrule", m.val(false))])
        })
        .collect();

    let flow_logs: BTreeSet<String> = t
        .by_type("AWS::EC2::FlowLog")
        .filter(|f| {
            let typ = t.r_string(f, "ResourceType", "");
            typ["unresolvable"] != true && typ["value"] == "VPC"
        })
        .map(|f| {
            t.r_string(f, "ResourceId", "")["value"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
        .collect();
    let vpcs: Vec<J> = t
        .by_type("AWS::EC2::VPC")
        .map(|r| {
            let m = t.resource_meta(r);
            m.obj([
                ("isdefault", m.clone().unresolved().val(false)),
                ("flowlogsenabled", m.val(flow_logs.contains(&*r.id))),
            ])
        })
        .collect();
    let subnets: Vec<J> = t
        .by_type("AWS::EC2::Subnet")
        .map(|r| {
            t.resource_meta(r).obj([(
                "mappubliciponlaunch",
                t.r_bool(r, "MapPublicIpOnLaunch", false),
            )])
        })
        .collect();
    let volumes: Vec<J> = t
        .by_type("AWS::EC2::Volume")
        .map(|r| {
            let m = t.resource_meta(r);
            m.obj([(
                "encryption",
                m.obj([
                    ("enabled", t.r_bool(r, "Encrypted", false)),
                    ("kmskeyid", t.r_string(r, "KmsKeyId", "")),
                ]),
            )])
        })
        .collect();
    json!({
        "launchconfigurations": list(configurations),
        "launchtemplates": list(templates),
        "instances": list(instances),
        "vpcs": list(vpcs),
        "networkacls": list(acls),
        "securitygroups": list(groups.into_values().collect()),
        "subnets": list(subnets),
        "volumes": list(volumes),
    })
}

// ---- s3 ----

fn s3(t: &Template) -> J {
    const ALGORITHMS: &[&str] = &["AES256", "aws:fsx", "aws:backup", "aws:kms", "aws:kms:dsse"];
    let mut buckets: Vec<(String, J)> = Vec::new();
    for r in t.by_type("AWS::S3::Bucket") {
        let m = t.resource_meta(r);
        let name = t.r_string(r, "BucketName", "");
        let block = t.resource_property(r, "PublicAccessBlockConfiguration");
        let access = (!block.is_nil()).then(|| {
            t.meta(&block).obj([
                (
                    "blockpublicacls",
                    t.p_bool(&block, "BlockPublicAcls", false),
                ),
                (
                    "blockpublicpolicy",
                    t.p_bool(&block, "BlockPublicPolicy", false),
                ),
                (
                    "ignorepublicacls",
                    t.p_bool(&block, "IgnorePublicAcls", false),
                ),
                (
                    "restrictpublicbuckets",
                    t.p_bool(&block, "RestrictPublicBuckets", false),
                ),
            ])
        });
        let mut enabled = m.val(false);
        let mut algorithm = m.val("");
        let mut key = m.val("");
        let rules = t.resource_property(r, "BucketEncryption.ServerSideEncryptionConfiguration");
        if present(&rules) {
            for rule in t.as_list(&rules) {
                let algo = t
                    .property(&rule, "ServerSideEncryptionByDefault.SSEAlgorithm")
                    .unwrap_or_else(P::nil);
                if let Some(a) = resolved_string(t, &algo) {
                    enabled = t.meta(&algo).val(ALGORITHMS.contains(&a.as_str()));
                    algorithm = t.meta(&algo).val(a);
                }
                let kms = t
                    .property(&rule, "ServerSideEncryptionByDefault.KMSMasterKeyID")
                    .unwrap_or_else(P::nil);
                if let Some(k) = resolved_string(t, &kms).filter(|k| !k.is_empty()) {
                    key = t.meta(&kms).val(k);
                }
            }
        }
        let status = t.resource_property(r, "VersioningConfiguration.Status");
        let versioned = if status.is_nil() {
            m.val(false)
        } else {
            let on = resolved_string(t, &status).is_some_and(|s| s == "Enabled");
            t.meta(&status).val(on)
        };
        let mut logging = m.obj([("enabled", m.val(false)), ("targetbucket", m.val(""))]);
        let config = t.resource_property(r, "LoggingConfiguration");
        if present(&config) {
            let target = t.p_string(&config, "DestinationBucketName", "");
            if target["value"] != "" || target["unresolvable"] == true {
                logging["enabled"] = t.meta(&config).val(true);
            }
            logging["targetbucket"] = target;
        }
        let mut policies = Vec::new();
        for p in t.by_type("AWS::S3::BucketPolicy") {
            let target = t.r_string(p, "Bucket", "");
            // NotEqualTo is false for an unresolvable value, which matches every bucket.
            let resolvable = target["unresolvable"] != true;
            let value = target["value"].as_str().unwrap_or_default();
            if resolvable && value != name["value"].as_str().unwrap_or_default() && value != &*r.id
            {
                continue;
            }
            let doc = t.resource_property(p, "PolicyDocument");
            if doc.is_nil() {
                continue;
            }
            let meta = t.meta(&doc);
            if let Some(policy) = policy(t, meta.val(""), &doc, meta) {
                policies.push(policy);
            }
        }
        let mut acl = t.r_string(r, "AccessControl", "private");
        let words: Vec<String> = regex_words(acl["value"].as_str().unwrap_or_default());
        acl["value"] = words.join("-").to_lowercase().into();
        let bucket = m.obj([
            ("name", name.clone()),
            ("publicaccessblock", access.unwrap_or(J::Null)),
            (
                "encryption",
                m.obj([
                    ("enabled", enabled),
                    ("algorithm", algorithm),
                    ("kmskeyid", key),
                ]),
            ),
            (
                "versioning",
                m.obj([
                    ("enabled", versioned),
                    ("mfadelete", m.clone().unresolved().val(false)),
                ]),
            ),
            ("logging", logging),
            ("acl", acl),
            ("bucketlocation", m.val("")),
            ("bucketpolicies", list(policies)),
        ]);
        buckets.push((
            name["value"].as_str().unwrap_or_default().to_string(),
            bucket,
        ));
    }
    // ponytail: Go sorts with pdqsort, unstable past 12 equal names; order only feeds the sort
    // of the final hits.
    buckets.sort_by(|a, b| a.0.cmp(&b.0));
    list(buckets.into_iter().map(|(_, b)| b).collect())
}

/// `[A-Z][^A-Z]*` matches, as convertAclValue joins them.
fn regex_words(s: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    for c in s.chars() {
        if c.is_ascii_uppercase() {
            words.push(c.to_string());
        } else if let Some(w) = words.last_mut() {
            w.push(c);
        }
    }
    words
}

// ---- lambda, cloudwatch, sns, sqs ----

fn lambda(t: &Template) -> J {
    list(
        t.by_type("AWS::Lambda::Function")
            .map(|f| {
                let m = t.resource_meta(f);
                let permissions: Vec<J> = t
                    .by_type("AWS::Lambda::Permission")
                    .filter(|p| {
                        let name = t.r_string(p, "FunctionName", "");
                        name["unresolvable"] != true && name["value"] == *f.id
                    })
                    .map(|p| {
                        t.resource_meta(p).obj([
                            ("principal", t.r_string(p, "Principal", "")),
                            ("sourcearn", t.r_string(p, "SourceArn", "")),
                        ])
                    })
                    .collect();
                let config = t.resource_property(f, "TracingConfig");
                // Without TracingConfig Trivy's mode has no location, so obj_by_path reports
                // the function.
                let tracing = if present(&config) {
                    t.meta(&config)
                        .obj([("mode", t.p_string(&config, "Mode", ""))])
                } else {
                    m.obj([("mode", m.val(""))])
                };
                m.obj([("tracing", tracing), ("permissions", list(permissions))])
            })
            .collect(),
    )
}

fn log_groups(t: &Template) -> J {
    list(
        t.by_type("AWS::Logs::LogGroup")
            .map(|r| {
                t.resource_meta(r).obj([
                    ("name", t.r_string(r, "LogGroupName", "")),
                    ("kmskeyid", t.r_string(r, "KmsKeyId", "")),
                    ("retentionindays", t.r_int(r, "RetentionInDays", 0)),
                ])
            })
            .collect(),
    )
}

fn sns(t: &Template) -> J {
    list(
        t.by_type("AWS::SNS::Topic")
            .map(|r| {
                let m = t.resource_meta(r);
                m.obj([(
                    "encryption",
                    m.obj([("kmskeyid", t.r_string(r, "KmsMasterKeyId", ""))]),
                )])
            })
            .collect(),
    )
}

fn sqs(t: &Template) -> J {
    list(
        t.by_type("AWS::SQS::Queue")
            .map(|r| {
                let m = t.resource_meta(r);
                let mut policies = Vec::new();
                'policies: for p in t.by_type("AWS::SQS::QueuePolicy") {
                    let doc = t.resource_property(p, "PolicyDocument");
                    let queues = t.resource_property(p, "Queues");
                    if doc.is_nil() || queues.is_nil() {
                        continue;
                    }
                    for q in t.as_list(&queues) {
                        if resolved_string(t, &q).is_some_and(|q| q == *r.id) {
                            let meta = t.meta(&doc);
                            if let Some(policy) = policy(t, meta.val(""), &doc, meta) {
                                policies.push(policy);
                                break 'policies;
                            }
                        }
                    }
                }
                m.obj([
                    (
                        "encryption",
                        m.obj([
                            (
                                "managedencryption",
                                t.r_bool(r, "SqsManagedSseEnabled", false),
                            ),
                            ("kmskeyid", t.r_string(r, "KmsMasterKeyId", "")),
                        ]),
                    ),
                    ("policies", list(policies)),
                ])
            })
            .collect(),
    )
}

fn by_type(t: &Template, typ: &str, fields: impl Fn(&Resource) -> Vec<(&'static str, J)>) -> J {
    list(
        t.by_type(typ)
            .map(|r| t.resource_meta(r).obj(fields(r)))
            .collect(),
    )
}

// ---- dynamodb, elb ----

fn dynamodb(t: &Template) -> J {
    let dax = by_type(t, "AWS::DAX::Cluster", |r| {
        let m = t.resource_meta(r);
        let sse = t.resource_property(r, "SSESpecification");
        let encryption = if present(&sse) {
            t.meta(&sse).obj([
                ("enabled", t.r_bool(r, "SSESpecification.SSEEnabled", false)),
                ("kmskeyid", t.meta(&sse).unresolved().val("")),
            ])
        } else {
            m.obj([("enabled", m.val(false)), ("kmskeyid", m.val(""))])
        };
        vec![
            ("serversideencryption", encryption),
            ("pointintimerecovery", m.clone().unresolved().val(false)),
        ]
    });
    let tables = by_type(t, "AWS::DynamoDB::Table", |r| {
        let sse = t.resource_property(r, "SSESpecification");
        vec![
            (
                "serversideencryption",
                t.meta(&sse).obj([
                    ("enabled", t.p_bool(&sse, "SSEEnabled", false)),
                    (
                        "kmskeyid",
                        t.p_string(&sse, "KMSMasterKeyId", "alias/aws/dynamodb"),
                    ),
                ]),
            ),
            (
                "pointintimerecovery",
                t.r_bool(
                    r,
                    "PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled",
                    false,
                ),
            ),
        ]
    });
    json!({"daxclusters": dax, "tables": tables})
}

fn load_balancers(t: &Template) -> J {
    by_type(t, "AWS::ElasticLoadBalancingV2::LoadBalancer", |lb| {
        let m = t.resource_meta(lb);
        let scheme = t.resource_property(lb, "Scheme");
        // IsNotString is false for an unresolved scheme, whose EqualTo is then false.
        let internal = match resolved_string(t, &scheme) {
            Some(s) => t.meta(&scheme).val(s.eq_ignore_ascii_case("internal")),
            None if scheme.unresolved => t.meta(&scheme).val(false),
            None => m.val(false),
        };
        let attributes = t.resource_property(lb, "LoadBalancerAttributes");
        let mut drop = m.val(false);
        if !attributes.unresolved && matches!(attributes.v, V::List(_)) {
            for attr in t.as_list(&attributes) {
                if t.p_string(&attr, "Key", "")["value"]
                    == "routing.http.drop_invalid_header_fields.enabled"
                {
                    drop = t.p_bool(&attr, "Value", false);
                    break;
                }
            }
        }
        let listeners: Vec<J> = t
            .by_type("AWS::ElasticLoadBalancingV2::Listener")
            .filter(|l| t.r_string(l, "LoadBalancerArn", "")["value"] == *lb.id)
            .map(|l| {
                let actions = t.resource_property(l, "DefaultActions");
                let actions: Vec<J> = if !actions.unresolved && matches!(actions.v, V::List(_)) {
                    t.as_list(&actions)
                        .iter()
                        .map(|a| {
                            // GetProperty("Type").AsStringValue(): a function failing on this
                            // first read is an explicit empty string.
                            let typ = t.property(a, "Type").unwrap_or_else(P::nil);
                            let value = t
                                .meta(&typ)
                                .val(resolved_string(t, &typ).unwrap_or_default());
                            t.meta(a).obj([("type", value)])
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                t.resource_meta(l).obj([
                    ("protocol", t.r_string(l, "Protocol", "HTTP")),
                    ("tlspolicy", t.r_string(l, "SslPolicy", "")),
                    ("defaultactions", list(actions)),
                ])
            })
            .collect();
        vec![
            ("type", t.r_string(lb, "Type", "application")),
            ("dropinvalidheaderfields", drop),
            ("internal", internal),
            ("listeners", list(listeners)),
        ]
    })
}
