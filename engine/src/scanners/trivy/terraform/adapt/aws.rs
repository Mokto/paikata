use super::*;

pub(super) fn adapt(m: &Modules) -> J {
    let mut out = adapt_core(m);
    out["rds"] = rds(m);
    for (k, v) in misc_aws(m)
        .into_iter()
        .chain(mq_msk_neptune(m))
        .chain(redshift_sns_ssm_workspaces(m))
    {
        out[k] = v;
    }
    out
}

fn adapt_core(m: &Modules) -> J {
    json!({
        "meta": {"tfproviders": providers(m)},
        "apigateway": {"v1": {"apis": apis_v1(m), "domainnames": domains_v1(m)},
                       "v2": {"apis": apis_v2(m), "domainnames": domains_v2(m)}},
        "athena": {"databases": athena_databases(m), "workgroups": athena_workgroups(m)},
        "cloudfront": {"distributions": distributions(m)},
        "cloudtrail": {"trails": trails(m)},
        "cloudwatch": {"loggroups": log_groups(m)},
        "codebuild": {"projects": codebuild(m)},
        "config": {"configurationaggregrator": aggregator(m)},
        "documentdb": {"clusters": docdb(m)},
        "dynamodb": dynamodb(m),
        "ec2": ec2(m),
        "efs": {"filesystems": efs(m)},
        "eks": {"clusters": eks(m)},
        "elasticache": elasticache(m),
        "elasticsearch": {"domains": domains(m)},
        "ecr": {"repositories": ecr(m)},
        "ecs": ecs(m),
        "iam": iam(m),
    })
}

fn providers(m: &Modules) -> J {
    let mut out = Vec::new();
    for b in m
        .blocks()
        .filter(|b| b.kind == "provider" && b.label() == "aws")
    {
        let meta = Meta::of(b);
        let s = |name| string(b, name, "");
        let f = |name| boolean(b, name, false);
        let default_tags = match b
            .block("default_tags")
            .and_then(|t| t.attr("tags").map(|a| (t, a)))
        {
            Some((t, a)) => Meta::attr(t, a).obj([("tags", map_of(t, a))]),
            None => J::Null,
        };
        let empty = |names: &[&'static str]| meta.obj(names.iter().map(|n| (*n, meta.val(""))));
        out.push(meta.obj([
            ("alias", s("alias")),
            ("version", s("version")),
            ("accesskey", s("access_key")),
            (
                "allowedaccountsids",
                list(strings(b, "allowed_account_ids")),
            ),
            (
                "assumerole",
                empty(&[
                    "duration",
                    "externalid",
                    "policy",
                    "rolearn",
                    "sessionname",
                    "sourceidentity",
                ]),
            ),
            (
                "assumerolewithwebidentity",
                empty(&[
                    "duration",
                    "policy",
                    "rolearn",
                    "sessionname",
                    "webidentitytoken",
                    "webidentitytokenfile",
                ]),
            ),
            ("customcabundle", s("custom_ca_bundle")),
            ("defaulttags", default_tags),
            (
                "ec2metadataserviceendpoint",
                s("ec2_metadata_service_endpoint"),
            ),
            (
                "ec2metadataserviceendpointmode",
                s("ec2_metadata_service_endpoint_mode"),
            ),
            ("endpoints", meta.val(json!({}))),
            (
                "forbiddenaccountids",
                list(strings(b, "forbidden_account_ids")),
            ),
            ("httpproxy", s("http_proxy")),
            ("insecure", f("insecure")),
            ("maxretries", int(b, "max_retries", 25)),
            ("profile", s("profile")),
            ("region", s("region")),
            ("retrymode", s("retry_mode")),
            ("s3usepathstyle", f("s3_use_path_style")),
            (
                "s3useast1regionalendpoint",
                s("s3_us_east_1_regional_endpoint"),
            ),
            ("secretkey", s("secret_key")),
            ("sharedconfigfiles", json!([meta.val("~/.aws/config")])),
            (
                "sharedcredentialsfiles",
                json!([meta.val("~/.aws/credentials")]),
            ),
            (
                "skipcredentialsvalidation",
                f("skip_credentials_validation"),
            ),
            ("skipmetadataapicheck", f("skip_metadata_api_check")),
            ("skipregionvalidation", f("skip_region_validation")),
            ("skiprequestingaccountid", f("skip_requesting_account_id")),
            ("stsregion", s("sts_region")),
            ("token", s("token")),
            ("usedualstackendpoint", f("use_dualstack_endpoint")),
            ("usefipsendpoint", f("use_fips_endpoint")),
        ]));
    }
    list(out)
}

fn methods_v1(m: &Modules, parent: &Block) -> Vec<J> {
    m.referencing(parent, "aws_api_gateway_method", "resource_id")
        .into_iter()
        .map(|b| {
            Meta::of(b).obj([
                ("httpmethod", string(b, "http_method", "")),
                ("authorizationtype", string(b, "authorization", "")),
                ("apikeyrequired", boolean(b, "api_key_required", false)),
            ])
        })
        .collect()
}

fn stage_v1(m: &Modules, b: &Block) -> J {
    let meta = Meta::of(b);
    let settings: Vec<J> = m
        .referencing(b, "aws_api_gateway_method_settings", "stage_name")
        .into_iter()
        .map(|ms| {
            let mm = Meta::of(ms);
            let mut encrypted = mm.val(false);
            let mut enabled = mm.val(false);
            if let Some(s) = ms.block("settings") {
                if s.attr("cache_data_encrypted").is_some() {
                    encrypted = boolean(s, "cache_data_encrypted", false);
                }
                if s.attr("caching_enabled").is_some() {
                    enabled = boolean(s, "caching_enabled", false);
                }
            }
            mm.obj([
                ("method", mm.val("")),
                ("cachedataencrypted", encrypted),
                ("cacheenabled", enabled),
            ])
        })
        .collect();
    let logging = match b.block("access_log_settings") {
        Some(l) => Meta::of(l).obj([("cloudwatchloggrouparn", string(l, "destination_arn", ""))]),
        None => meta.obj([("cloudwatchloggrouparn", meta.val(""))]),
    };
    meta.obj([
        ("name", string(b, "stage_name", "")),
        ("accesslogging", logging),
        (
            "xraytracingenabled",
            boolean(b, "xray_tracing_enabled", false),
        ),
        ("restmethodsettings", list(settings)),
    ])
}

fn apis_v1(m: &Modules) -> J {
    let mut orphans = Orphans::new(m, &["aws_api_gateway_stage"]);
    let mut out = Vec::new();
    for api in m.resources("aws_api_gateway_rest_api") {
        let mut resources = Vec::new();
        let methods = methods_v1(m, api);
        if !methods.is_empty() {
            resources.push(Meta::of(api).obj([("methods", J::Array(methods))]));
        }
        for r in m.referencing(api, "aws_api_gateway_resource", "rest_api_id") {
            resources.push(Meta::of(r).obj([("methods", list(methods_v1(m, r)))]));
        }
        let mut stages = Vec::new();
        for s in m.referencing(api, "aws_api_gateway_stage", "rest_api_id") {
            orphans.resolve(&s.id);
            stages.push(stage_v1(m, s));
        }
        out.push(Meta::of(api).obj([
            ("name", string(api, "name", "")),
            ("stages", list(stages)),
            ("resources", list(resources)),
        ]));
    }
    let stages: Vec<J> = orphans.orphans().map(|s| stage_v1(m, s)).collect();
    if !stages.is_empty() {
        let none = Meta::none();
        out.push(none.obj([("name", none.val("")), ("stages", J::Array(stages))]));
    }
    list(out)
}

fn stage_v2(b: &Block) -> J {
    let meta = Meta::of(b);
    let logging = match b.block("access_log_settings") {
        Some(l) => Meta::of(l).obj([("cloudwatchloggrouparn", string(l, "destination_arn", ""))]),
        None => meta.obj([("cloudwatchloggrouparn", meta.val(""))]),
    };
    meta.obj([("name", string(b, "name", "")), ("accesslogging", logging)])
}

fn apis_v2(m: &Modules) -> J {
    let mut orphans = Orphans::new(m, &["aws_apigatewayv2_stage"]);
    let mut out = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for api in one.resources("aws_apigatewayv2_api") {
            let mut stages = Vec::new();
            for s in one.referencing(api, "aws_apigatewayv2_stage", "api_id") {
                orphans.resolve(&s.id);
                stages.push(stage_v2(s));
            }
            out.push(Meta::of(api).obj([
                ("name", string(api, "name", "")),
                ("protocoltype", string(api, "protocol_type", "")),
                ("stages", list(stages)),
            ]));
        }
    }
    let stages: Vec<J> = orphans.orphans().map(stage_v2).collect();
    if !stages.is_empty() {
        let none = Meta::none();
        out.push(none.obj([
            ("name", none.val("")),
            ("protocoltype", none.clone().unresolved().val("")),
            ("stages", J::Array(stages)),
        ]));
    }
    list(out)
}

fn domains_v1(m: &Modules) -> J {
    list(
        m.resources("aws_api_gateway_domain_name")
            .map(|b| {
                Meta::of(b).obj([
                    ("name", string(b, "domain_name", "")),
                    ("securitypolicy", string(b, "security_policy", "TLS_1_2")),
                ])
            })
            .collect(),
    )
}

fn domains_v2(m: &Modules) -> J {
    list(
        m.resources("aws_apigatewayv2_domain_name")
            .map(|b| {
                let policy = match b.block("domain_name_configuration") {
                    Some(c) => string(c, "security_policy", "TLS_1_2"),
                    None => Meta::of(b).val("TLS_1_2"),
                };
                Meta::of(b).obj([
                    ("name", string(b, "domain_name", "")),
                    ("securitypolicy", policy),
                ])
            })
            .collect(),
    )
}

fn athena_encryption(b: &Block, config: Option<&Block>) -> J {
    match config {
        Some(c) => Meta::of(c).obj([("type", string(c, "encryption_option", ""))]),
        None => Meta::of(b).obj([("type", Meta::of(b).val(""))]),
    }
}

fn athena_databases(m: &Modules) -> J {
    list(
        m.resources("aws_athena_database")
            .map(|b| {
                Meta::of(b).obj([
                    ("name", string(b, "name", "")),
                    (
                        "encryption",
                        athena_encryption(b, b.block("encryption_configuration")),
                    ),
                ])
            })
            .collect(),
    )
}

fn athena_workgroups(m: &Modules) -> J {
    list(
        m.resources("aws_athena_workgroup")
            .map(|b| {
                let meta = Meta::of(b);
                let mut enforce = meta.val(false);
                let mut encryption = athena_encryption(b, None);
                if let Some(c) = b.block("configuration") {
                    enforce = boolean(c, "enforce_workgroup_configuration", true);
                    // Trivy dereferences a missing result_configuration as an empty block.
                    if let Some(e) = c
                        .block("result_configuration")
                        .and_then(|r| r.block("encryption_configuration"))
                    {
                        encryption = athena_encryption(b, Some(e));
                    }
                }
                meta.obj([
                    ("name", string(b, "name", "")),
                    ("encryption", encryption),
                    ("enforceconfiguration", enforce),
                ])
            })
            .collect(),
    )
}

fn distributions(m: &Modules) -> J {
    let mut out = Vec::new();
    for b in m.resources("aws_cloudfront_distribution") {
        let meta = Meta::of(b);
        let mut logging = vec![("bucket", meta.val(""))];
        let mut logging_meta = meta.clone();
        if let Some(l) = b.block("logging_config") {
            logging_meta = Meta::of(l);
            logging = vec![("bucket", string(l, "bucket", ""))];
        }
        let mut v2 = meta.val(false);
        for source in m.referencing(b, "aws_cloudwatch_log_delivery_source", "resource_arn") {
            if !equals(source, "log_type", "ACCESS_LOGS") {
                continue;
            }
            if let Some(d) = m
                .referencing(
                    source,
                    "aws_cloudwatch_log_delivery",
                    "delivery_source_name",
                )
                .first()
            {
                v2 = Meta::of(d).val(true);
                break;
            }
        }
        logging.push(("v2", meta.obj([("enabled", v2)])));
        let default = match b.block("default_cache_behavior") {
            Some(c) => Meta::of(c).obj([(
                "viewerprotocolpolicy",
                string(c, "viewer_protocol_policy", ""),
            )]),
            None => meta.obj([("viewerprotocolpolicy", meta.val(""))]),
        };
        let ordered: Vec<J> = b
            .blocks("ordered_cache_behavior")
            .map(|c| {
                Meta::of(c).obj([(
                    "viewerprotocolpolicy",
                    string(c, "viewer_protocol_policy", ""),
                )])
            })
            .collect();
        let cert = match b.block("viewer_certificate") {
            Some(c) => Meta::of(c).obj([
                (
                    "minimumprotocolversion",
                    string(c, "minimum_protocol_version", "TLSv1"),
                ),
                ("sslsupportmethod", string(c, "ssl_support_method", "")),
                (
                    "cloudfrontdefaultcertificate",
                    boolean(c, "cloudfront_default_certificate", false),
                ),
            ]),
            None => meta.obj([("minimumprotocolversion", meta.val("TLSv1"))]),
        };
        out.push(meta.obj([
            ("wafid", string(b, "web_acl_id", "")),
            ("logging", logging_meta.obj(logging)),
            ("defaultcachebehaviour", default),
            ("orderercachebehaviours", list(ordered)),
            ("viewercertificate", cert),
        ]));
    }
    list(out)
}

fn trails(m: &Modules) -> J {
    list(
        m.resources("aws_cloudtrail")
            .map(|b| {
                let selectors: Vec<J> = b
                    .blocks("event_selector")
                    .map(|sel| {
                        let resources: Vec<J> = sel
                            .blocks("data_resource")
                            .map(|r| {
                                let values = r
                                    .attr("values")
                                    .map(|a| strings_of(r, a))
                                    .unwrap_or_default();
                                Meta::of(r).obj([
                                    ("type", string(r, "type", "")),
                                    ("values", list(values)),
                                ])
                            })
                            .collect();
                        Meta::of(sel).obj([
                            ("dataresources", list(resources)),
                            ("readwritetype", string(sel, "read_write_type", "All")),
                        ])
                    })
                    .collect();
                Meta::of(b).obj([
                    ("name", string(b, "name", "")),
                    (
                        "enablelogfilevalidation",
                        boolean(b, "enable_log_file_validation", false),
                    ),
                    ("ismultiregion", boolean(b, "is_multi_region_trail", false)),
                    ("kmskeyid", string(b, "kms_key_id", "")),
                    (
                        "cloudwatchlogsloggrouparn",
                        string(b, "cloud_watch_logs_group_arn", ""),
                    ),
                    ("islogging", boolean(b, "enable_logging", true)),
                    ("bucketname", string(b, "s3_bucket_name", "")),
                    ("eventselectors", list(selectors)),
                ])
            })
            .collect(),
    )
}

fn log_groups(m: &Modules) -> J {
    let mut out = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for b in one.resources("aws_cloudwatch_log_group") {
            let mut key = string(b, "kms_key_id", "");
            if let Some(k) = b
                .attr("kms_key_id")
                .and_then(|a| Modules::referenced_in(module, a, b))
            {
                key = Meta::of(k).val(full_name(k));
            }
            out.push(Meta::of(b).obj([
                ("arn", Meta::of(b).val("")),
                ("name", string(b, "name", "")),
                ("kmskeyid", key),
                ("retentionindays", int(b, "retention_in_days", 0)),
            ]));
        }
    }
    list(out)
}

fn codebuild(m: &Modules) -> J {
    list(
        m.resources("aws_codebuild_project")
            .map(|b| {
                let meta = Meta::of(b);
                let mut artifacts = meta.obj([("encryptionenabled", meta.val(true))]);
                let mut has_artifacts = false;
                if let Some(a) = b.block("artifacts") {
                    has_artifacts = !equals(a, "type", "NO_ARTIFACTS");
                    let enabled = !(attr_true(a, "encryption_disabled") && has_artifacts);
                    artifacts = Meta::of(a).obj([("encryptionenabled", Meta::of(a).val(enabled))]);
                }
                let secondary: Vec<J> = b
                    .blocks("secondary_artifacts")
                    .map(|s| {
                        let enabled = !(attr_true(s, "encryption_disabled") && has_artifacts);
                        Meta::of(s).obj([("encryptionenabled", Meta::of(s).val(enabled))])
                    })
                    .collect();
                meta.obj([
                    ("artifactsettings", artifacts),
                    ("secondaryartifactsettings", list(secondary)),
                ])
            })
            .collect(),
    )
}

fn aggregator(m: &Modules) -> J {
    let none = Meta::none();
    let mut out = none.obj([("sourceallregions", none.val(false))]);
    for b in m.resources("aws_config_configuration_aggregator") {
        let source = b
            .children
            .iter()
            .find(|c| c.kind == "account_aggregation_source")
            .or_else(|| b.block("organization_aggregation_source"));
        let all = match source {
            Some(s) => boolean(s, "all_regions", false),
            None => Meta::of(b).val(false),
        };
        out = Meta::of(b).obj([("sourceallregions", all)]);
    }
    out
}

// ---- IAM documents (github.com/aquasecurity/iamgo v0.0.10) ----

type Strings = Option<Vec<String>>;

#[derive(Default, Clone)]
struct Principals {
    all: bool,
    aws: Strings,
    canonical: Strings,
    federated: Strings,
    service: Strings,
}

#[derive(Default, Clone)]
struct Statement {
    sid: String,
    effect: String,
    principal: Principals,
    not_principal: Principals,
    action: Strings,
    not_action: Strings,
    resource: Strings,
    not_resource: Strings,
    conditions: Vec<(String, String, Strings)>,
}

#[derive(Default, Clone)]
pub(super) struct Document {
    version: String,
    id: String,
    statements: Option<Vec<Statement>>,
}

fn strings_json(s: &Strings) -> J {
    s.as_ref().map_or(J::Null, |v| json!(v))
}

fn principals_json(p: &Principals) -> J {
    if p.all {
        return json!("*");
    }
    let mut m = Map::new();
    for (k, v) in [
        ("AWS", &p.aws),
        ("CanonicalUsers", &p.canonical),
        ("Federated", &p.federated),
        ("Service", &p.service),
    ] {
        if v.as_ref().is_some_and(|v| !v.is_empty()) {
            m.insert(k.into(), strings_json(v));
        }
    }
    J::Object(m)
}

/// Go `encoding/json` output: struct fields in declaration order, map keys sorted.
fn go_json(j: &J, out: &mut String) {
    match j {
        J::Object(m) => {
            out.push('{');
            for (i, (k, v)) in m.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if super::super::value::json_string(k, out).is_none() {
                    unsure();
                }
                out.push(':');
                go_json(v, out);
            }
            out.push('}');
        }
        J::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                go_json(v, out);
            }
            out.push(']');
        }
        J::String(s) => {
            if super::super::value::json_string(s, out).is_none() {
                unsure();
            }
        }
        other => out.push_str(&other.to_string()),
    }
}

fn strings_text(s: &Strings, out: &mut String) {
    go_json(&strings_json(s), out);
}

impl Document {
    fn text(&self) -> String {
        let mut out = String::from("{\"Version\":");
        go_json(&J::String(self.version.clone()), &mut out);
        out.push_str(",\"Id\":");
        go_json(&J::String(self.id.clone()), &mut out);
        out.push_str(",\"Statement\":");
        match &self.statements {
            None => out.push_str("null"),
            Some(list) => {
                out.push('[');
                for (i, s) in list.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let mut cond: Map<String, J> = Map::new();
                    for (op, key, values) in &s.conditions {
                        let entry = cond.entry(op.clone()).or_insert_with(|| json!({}));
                        entry[key.as_str()] = strings_json(values);
                    }
                    out.push_str("{\"Sid\":");
                    go_json(&J::String(s.sid.clone()), &mut out);
                    out.push_str(",\"Effect\":");
                    go_json(&J::String(s.effect.clone()), &mut out);
                    out.push_str(",\"Principal\":");
                    go_json(&principals_json(&s.principal), &mut out);
                    out.push_str(",\"NotPrincipal\":");
                    go_json(&principals_json(&s.not_principal), &mut out);
                    for (name, v) in [
                        ("Action", &s.action),
                        ("NotAction", &s.not_action),
                        ("Resource", &s.resource),
                        ("NotResource", &s.not_resource),
                    ] {
                        out.push_str(&format!(",\"{name}\":"));
                        strings_text(v, &mut out);
                    }
                    out.push_str(",\"Condition\":");
                    go_json(&J::Object(cond), &mut out);
                    out.push('}');
                }
                out.push(']');
            }
        }
        out.push('}');
        out
    }

    /// `iam.Document.ToRego`, compacted: no `unresolvable` key.
    pub(super) fn rego(&self, meta: &Meta) -> J {
        let mut m = meta.json();
        m.as_object_mut().unwrap().remove("unresolvable");
        m["value"] = self.text().into();
        m
    }

    fn s3_full_access() -> Document {
        Document {
            version: "2012-10-17".into(),
            id: String::new(),
            statements: Some(vec![Statement {
                effect: "Allow".into(),
                action: Some(vec!["s3:*".into(), "s3-object-lambda:*".into()]),
                resource: Some(vec!["*".into()]),
                ..Default::default()
            }]),
        }
    }
}

/// jfather decoding into iamgo types. `Err` is a decode error; `unsure` covers inputs whose
/// result Rust can't vouch for.
fn decode_string(j: Option<&J>) -> Result<String, ()> {
    match j {
        None | Some(J::Null) => Ok(String::new()),
        Some(J::String(s)) => Ok(s.clone()),
        _ => Err(()),
    }
}

/// iamgo formats a multi-value element with `%s`: nested string lists print as `[a b]`.
fn go_string(v: &J) -> Option<String> {
    match v {
        J::String(s) => Some(s.clone()),
        J::Array(items) => {
            let parts: Option<Vec<String>> = items.iter().map(go_string).collect();
            Some(format!("[{}]", parts?.join(" ")))
        }
        _ => None,
    }
}

fn decode_strings(j: Option<&J>) -> Result<Strings, ()> {
    Ok(match j {
        None => None,
        Some(J::Null) => Some(vec![String::new()]),
        Some(J::String(s)) => Some(vec![s.clone()]),
        Some(J::Bool(b)) => Some(vec![b.to_string()]),
        Some(J::Array(items)) => Some(
            items
                .iter()
                .map(|i| {
                    go_string(i).unwrap_or_else(|| {
                        unsure();
                        String::new()
                    })
                })
                .collect(),
        ),
        Some(_) => return Err(()),
    })
}

fn decode_principals(j: Option<&J>) -> Result<Principals, ()> {
    Ok(match j {
        None | Some(J::Null) => Principals::default(),
        Some(J::String(s)) => Principals {
            all: s == "*",
            ..Default::default()
        },
        Some(J::Object(m)) => Principals {
            all: match m.get("All") {
                None | Some(J::Null) => false,
                Some(J::Bool(b)) => *b,
                _ => return Err(()),
            },
            aws: decode_strings(m.get("AWS"))?,
            canonical: decode_strings(m.get("CanonicalUser"))?,
            federated: decode_strings(m.get("Federated"))?,
            service: decode_strings(m.get("Service"))?,
        },
        _ => return Err(()),
    })
}

fn decode_statement(j: &J) -> Result<Statement, ()> {
    let m = match j {
        J::Null => return Ok(Statement::default()),
        J::Object(m) => m,
        _ => return Err(()),
    };
    let mut conditions = Vec::new();
    match m.get("Condition") {
        None | Some(J::Null) => {}
        Some(J::Object(ops)) => {
            for (op, keys) in ops {
                match keys {
                    J::Null => {}
                    J::Object(keys) => {
                        for (k, v) in keys {
                            conditions.push((op.clone(), k.clone(), decode_strings(Some(v))?));
                        }
                    }
                    _ => return Err(()),
                }
            }
        }
        _ => return Err(()),
    }
    Ok(Statement {
        sid: decode_string(m.get("Sid"))?,
        effect: decode_string(m.get("Effect"))?,
        principal: decode_principals(m.get("Principal"))?,
        not_principal: decode_principals(m.get("NotPrincipal"))?,
        action: decode_strings(m.get("Action"))?,
        not_action: decode_strings(m.get("NotAction"))?,
        resource: decode_strings(m.get("Resource"))?,
        not_resource: decode_strings(m.get("NotResource"))?,
        conditions,
    })
}

/// `iamgo.Parse`.
pub(super) fn parse_document(text: &str) -> Result<Document, ()> {
    if text.starts_with('%') || text.contains("\\u") {
        unsure();
        return Err(());
    }
    let Ok(J::Object(m)) = serde_json::from_str::<J>(text) else {
        unsure();
        return Err(());
    };
    let statements = match m.get("Statement") {
        None | Some(J::Null) => None,
        Some(J::Array(items)) => match items
            .iter()
            .map(decode_statement)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(list) => Some(list),
            Err(()) => return Err(()),
        },
        Some(single) => Some(vec![decode_statement(single)?]),
    };
    Ok(Document {
        version: decode_string(m.get("Version"))?,
        id: decode_string(m.get("Id"))?,
        statements,
    })
}

fn string_attr(b: &Block, name: &str) -> Option<String> {
    match b.attr(name).and_then(|a| resolved(b, a)) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

fn iterable(b: &Block, name: &str) -> Option<Vec<String>> {
    let a = b.attr(name)?;
    let v = resolved(b, a)?;
    if !matches!(
        v,
        Value::List(..) | Value::Tuple(_) | Value::Set(..) | Value::Map(..) | Value::Object(_)
    ) {
        return None;
    }
    let values: Vec<String> = strings_of(b, a)
        .iter()
        .map(|j| j["value"].as_str().unwrap_or_default().to_string())
        .collect();
    Some(values)
}

fn non_empty(v: Vec<String>) -> Strings {
    (!v.is_empty()).then_some(v)
}

/// `ConvertTerraformDocument` for an `aws_iam_policy_document` data block.
fn convert_document(b: &Block) -> Result<Document, ()> {
    let mut doc = Document::default();
    if let Some(source) = string_attr(b, "source_json") {
        doc = parse_document(&source)?;
    }
    if let Some(id) = string_attr(b, "policy_id") {
        doc.id = id;
    }
    if let Some(v) = string_attr(b, "version") {
        doc.version = v;
    }
    for s in b.blocks("statement") {
        let mut st = Statement {
            sid: string_attr(s, "sid").unwrap_or_default(),
            effect: string_attr(s, "effect").unwrap_or_else(|| "Allow".into()),
            action: iterable(s, "actions").and_then(non_empty),
            not_action: iterable(s, "not_actions").and_then(non_empty),
            resource: iterable(s, "resources").and_then(non_empty),
            not_resource: iterable(s, "not_resources").and_then(non_empty),
            ..Default::default()
        };
        for p in s.blocks("principals") {
            let (Some(kind), Some(ids)) = (string_attr(p, "type"), iterable(p, "identifiers"))
            else {
                continue;
            };
            match kind.as_str() {
                "*" => st.principal.all = true,
                "AWS" => st.principal.aws = non_empty(ids),
                "Federated" => st.principal.federated = non_empty(ids),
                "Service" => st.principal.service = non_empty(ids),
                "CanonicalUser" => st.principal.canonical = non_empty(ids),
                _ => {}
            }
        }
        for c in s.blocks("condition") {
            let (Some(test), Some(var)) = (string_attr(c, "test"), string_attr(c, "variable"))
            else {
                continue;
            };
            let values: Vec<String> = c
                .attr("values")
                .map(|a| {
                    strings_of(c, a)
                        .iter()
                        .map(|j| j["value"].as_str().unwrap_or_default().to_string())
                        .collect()
                })
                .unwrap_or_default();
            if values.is_empty() {
                continue;
            }
            st.conditions.push((test, var, Some(values)));
        }
        let list = doc.statements.get_or_insert_with(Vec::new);
        match list
            .iter_mut()
            .find(|e| !e.sid.is_empty() && e.sid == st.sid)
        {
            Some(existing) => *existing = st,
            None => list.push(st),
        }
    }
    Ok(doc)
}

/// `ParsePolicyFromAttr`: the document and its metadata.
fn policy_from_attr(m: &Modules, owner: &Block, a: Option<&Attr>) -> Result<(Document, Meta), ()> {
    let Some(a) = a else {
        return Ok((Document::default(), Meta::of(owner)));
    };
    let Some(Value::String(text)) = resolved(owner, a) else {
        return Ok((Document::default(), Meta::of(owner)));
    };
    match m.by_id(&text) {
        None => {
            let doc = parse_document(&text.replace("&{", "${"))?;
            Ok((doc, Meta::attr(owner, a)))
        }
        Some(d) if d.kind == "data" && d.type_label() == "aws_iam_policy_document" => {
            match convert_document(d) {
                Ok(doc) => Ok((doc, Meta::of(d))),
                Err(()) => Ok((Document::default(), Meta::of(owner))),
            }
        }
        Some(_) => Ok((Document::default(), Meta::of(owner))),
    }
}

/// `parsePolicy`.
fn parse_policy(m: &Modules, b: &Block) -> Result<J, ()> {
    let (doc, meta) = policy_from_attr(m, b, b.attr("policy"))?;
    Ok(Meta::of(b).obj([
        ("name", string(b, "name", "")),
        ("document", doc.rego(&meta)),
        ("builtin", Meta::of(b).val(false)),
    ]))
}

fn attr_equals_str(b: &Block, a: &Attr, want: &str) -> bool {
    matches!(resolved(b, a), Some(Value::String(s)) if s.eq_ignore_ascii_case(want))
}

/// `applyForDependentResource` with `isDependentBlock` on the `name` attribute.
fn dependent<'a>(m: &Modules<'a>, owner: &Block, typ: &'a str, attr: &str) -> Option<&'a Block> {
    let name = match string(owner, "name", "")["value"].as_str() {
        Some(s) => s.to_string(),
        None => String::new(),
    };
    m.resources(typ).find(|r| {
        r.attr(attr).is_some_and(|a| {
            attr_equals_str(r, a, &owner.id)
                || attr_equals_str(r, a, &name)
                || references_block(a, owner)
        })
    })
}

fn attachment_policy(m: &Modules, r: &Block) -> Option<J> {
    let a = r.attr("policy_arn")?;
    if let Some(Value::String(arn)) = resolved(r, a)
        && matches!(
            arn.as_str(),
            "arn:aws:iam::aws:policy/AmazonS3FullAccess" | "AmazonS3FullAccess"
        )
    {
        let doc = Document::s3_full_access();
        return Some(match m.referenced(a, r) {
            Some(b) => {
                let meta = b
                    .attr("arn")
                    .map_or_else(|| Meta::of(b), |arn| Meta::attr(b, arn));
                Meta::of(b).obj([("document", doc.rego(&meta))])
            }
            None => Meta::of(r).obj([("document", doc.rego(&Meta::attr(r, a)))]),
        });
    }
    if matches!(
        a.expr,
        super::super::hcl::Expr::Scope(..) | super::super::hcl::Expr::Rel(..)
    ) && let Some(b) = m.referenced(a, r)
    {
        return parse_policy(m, b).ok();
    }
    Some(Meta::of(r).obj([("document", Document::default().rego(&Meta::of(r)))]))
}

fn iam(m: &Modules) -> J {
    let none = Meta::none();
    let mut password = none.obj([
        ("reusepreventioncount", none.val(0)),
        ("requirelowercase", none.val(false)),
        ("requireuppercase", none.val(false)),
        ("requirenumbers", none.val(false)),
        ("requiresymbols", none.val(false)),
        ("maxagedays", none.val(i64::MAX)),
        ("minimumlength", none.val(0)),
    ]);
    if let Some(p) = m.resources("aws_iam_account_password_policy").next() {
        let meta = Meta::of(p);
        let flag = |name| match p.attr(name) {
            Some(a) => Meta::attr(p, a).val(resolved(p, a).is_some_and(|v| is_true(&v))),
            None => meta.val(false),
        };
        let number =
            |name, def: i64| match p.attr(name).and_then(|a| resolved(p, a).map(|v| (a, v))) {
                Some((a, v)) if is_number(&v) => Meta::attr(p, a).val(as_number(&v) as i64),
                _ => meta.val(def),
            };
        password = meta.obj([
            (
                "reusepreventioncount",
                number("password_reuse_prevention", 0),
            ),
            ("requirelowercase", flag("require_lowercase_characters")),
            ("requireuppercase", flag("require_uppercase_characters")),
            ("requirenumbers", flag("require_numbers")),
            ("requiresymbols", flag("require_symbols")),
            ("maxagedays", number("max_password_age", i64::MAX)),
            ("minimumlength", number("minimum_password_length", 0)),
        ]);
    }
    let policies: Vec<J> = m
        .resources("aws_iam_policy")
        .filter_map(|b| parse_policy(m, b).ok())
        .collect();
    let attached = |owner: &Block, inline: &'static str, attach: &'static str, field: &str| {
        let mut out = Vec::new();
        if let Some(r) = dependent(m, owner, inline, field)
            && let Ok(p) = parse_policy(m, r)
        {
            out.push(p);
        }
        if let Some(r) = dependent(m, owner, attach, field)
            && let Some(p) = attachment_policy(m, r)
        {
            out.push(p);
        }
        out
    };
    let groups: Vec<J> = m
        .resources("aws_iam_group")
        .map(|g| {
            let p = attached(
                g,
                "aws_iam_group_policy",
                "aws_iam_group_policy_attachment",
                "group",
            );
            Meta::of(g).obj([("name", string(g, "name", "")), ("policies", list(p))])
        })
        .collect();
    let never = "0001-01-01T00:00:00Z";
    let users: Vec<J> = m
        .resources("aws_iam_user")
        .map(|u| {
            let meta = Meta::of(u);
            let p = attached(
                u,
                "aws_iam_user_policy",
                "aws_iam_user_policy_attachment",
                "user",
            );
            let keys: Vec<J> = dependent(m, u, "aws_iam_access_key", "user")
                .map(|k| {
                    let km = Meta::of(k);
                    let active = match k
                        .attr("status")
                        .filter(|a| matches!(resolved(k, a), Some(Value::String(_))))
                    {
                        Some(a) => Meta::attr(k, a).val(attr_equals_str(k, a, "Active")),
                        None => km.val(true),
                    };
                    km.obj([
                        ("accesskeyid", km.clone().unresolved().val("")),
                        ("active", active),
                        ("creationdate", km.clone().unresolved().val(never)),
                        ("lastaccess", km.clone().unresolved().val(never)),
                    ])
                })
                .into_iter()
                .collect();
            meta.obj([
                ("name", string(u, "name", "")),
                ("policies", list(p)),
                ("accesskeys", list(keys)),
                ("lastaccess", meta.clone().unresolved().val(never)),
            ])
        })
        .collect();
    let roles: Vec<J> = m
        .resources("aws_iam_role")
        .map(|r| {
            let mut p = Vec::new();
            if let Some(inline) = r.block("inline_policy")
                && let Ok(policy) = parse_policy(m, inline)
            {
                p.push(policy);
            }
            p.extend(attached(
                r,
                "aws_iam_role_policy",
                "aws_iam_role_policy_attachment",
                "role",
            ));
            Meta::of(r).obj([("name", string(r, "name", "")), ("policies", list(p))])
        })
        .collect();
    json!({
        "passwordpolicy": password,
        "policies": list(policies),
        "groups": list(groups),
        "users": list(users),
        "roles": list(roles),
    })
}

fn kms_name(module: &Module, b: &Block, a: Option<&Attr>, fallback: J) -> J {
    match a.and_then(|a| Modules::referenced_in(module, a, b)) {
        Some(k) => Meta::of(k).val(full_name(k)),
        None => fallback,
    }
}

fn docdb(m: &Modules) -> J {
    let mut out = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for b in one.resources("aws_docdb_cluster") {
            let instances: Vec<J> = one
                .referencing(b, "aws_docdb_cluster_instance", "cluster_identifier")
                .into_iter()
                .map(|i| Meta::of(i).obj([("kmskeyid", string(i, "kms_key_id", ""))]))
                .collect();
            out.push(Meta::of(b).obj([
                ("identifier", string(b, "cluster_identifier", "")),
                (
                    "enabledlogexports",
                    list(strings(b, "enabled_cloudwatch_logs_exports")),
                ),
                (
                    "backupretentionperiod",
                    int(b, "backup_retention_period", 0),
                ),
                ("instances", list(instances)),
                ("storageencrypted", boolean(b, "storage_encrypted", false)),
                ("kmskeyid", string(b, "kms_key_id", "")),
            ]));
        }
    }
    list(out)
}

fn dynamodb(m: &Modules) -> J {
    let mut clusters = Vec::new();
    let mut tables = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for (typ, out) in [
            ("aws_dax_cluster", &mut clusters),
            ("aws_dynamodb_table", &mut tables),
        ] {
            for b in one.resources(typ) {
                let meta = Meta::of(b);
                let sse = match b.block("server_side_encryption") {
                    Some(s) => {
                        let mut key = meta.val("");
                        if typ == "aws_dynamodb_table" {
                            key = kms_name(
                                module,
                                b,
                                s.attr("kms_key_arn"),
                                string(s, "kms_key_arn", "alias/aws/dynamodb"),
                            );
                        }
                        Meta::of(s)
                            .obj([("enabled", boolean(s, "enabled", false)), ("kmskeyid", key)])
                    }
                    None => meta.obj([("enabled", meta.val(false)), ("kmskeyid", meta.val(""))]),
                };
                let recovery = match b.block("point_in_time_recovery") {
                    Some(r) => boolean(r, "enabled", false),
                    None => meta.val(false),
                };
                out.push(meta.obj([
                    ("serversideencryption", sse),
                    ("pointintimerecovery", recovery),
                ]));
            }
        }
    }
    json!({"daxclusters": list(clusters), "tables": list(tables)})
}

fn ecr(m: &Modules) -> J {
    let mut out = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for b in one.resources("aws_ecr_repository") {
            let meta = Meta::of(b);
            let scanning = match b.block("image_scanning_configuration") {
                Some(s) => Meta::of(s).obj([("scanonpush", boolean(s, "scan_on_push", false))]),
                None => meta.obj([("scanonpush", meta.val(false))]),
            };
            let mut immutable = meta.val(false);
            if let Some(a) = b.attr("image_tag_mutability") {
                if attr_equals_str(b, a, "IMMUTABLE") {
                    immutable = Meta::attr(b, a).val(true);
                } else if attr_equals_str(b, a, "MUTABLE") {
                    immutable = Meta::attr(b, a).val(false);
                }
            }
            let mut policies = Vec::new();
            for p in one.referencing(b, "aws_ecr_repository_policy", "repository") {
                let Some(a) = p.attr("policy") else { continue };
                let Some(Value::String(text)) = resolved(p, a) else {
                    continue;
                };
                let pm = Meta::of(p);
                let doc = match one.by_id(&text) {
                    None => match parse_document(&text) {
                        Ok(doc) => doc.rego(&Meta::attr(p, a)),
                        Err(()) => continue,
                    },
                    Some(d) if d.kind == "data" && d.type_label() == "aws_iam_policy_document" => {
                        match convert_document(d) {
                            Ok(doc) => doc.rego(&Meta::of(d)),
                            Err(()) => continue,
                        }
                    }
                    Some(_) => continue,
                };
                policies.push(pm.obj([
                    ("name", pm.val("")),
                    ("document", doc),
                    ("builtin", pm.val(false)),
                ]));
            }
            let encryption = match b.block("encryption_configuration") {
                Some(e) => {
                    let mut key = string(e, "kms_key", "");
                    if e.attr("kms_key")
                        .is_some_and(|a| is_reference_to(a, "aws_kms_key"))
                    {
                        key = kms_name(module, e, e.attr("kms_key"), key);
                    }
                    Meta::of(e).obj([
                        ("type", string(e, "encryption_type", "AES256")),
                        ("kmskeyid", key),
                    ])
                }
                None => meta.obj([("type", meta.val("AES256")), ("kmskeyid", meta.val(""))]),
            };
            out.push(meta.obj([
                ("imagescanning", scanning),
                ("imagetagsimmutable", immutable),
                ("policies", list(policies)),
                ("encryption", encryption),
            ]));
        }
    }
    list(out)
}

/// `ecs.CreateDefinitionsFromString`: Go `encoding/json` into the container fields.
fn container_definitions(meta: &Meta, text: &str) -> Option<Vec<J>> {
    let Ok(parsed) = serde_json::from_str::<J>(text) else {
        unsure();
        return None;
    };
    let items = match parsed {
        J::Null => return Some(Vec::new()),
        J::Array(items) => items,
        _ => return None,
    };
    fn field<'a>(m: &'a Map<String, J>, name: &str) -> Option<&'a J> {
        let matches: Vec<_> = m
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .collect();
        if matches.len() > 1 {
            unsure();
        }
        matches.first().map(|(_, v)| *v)
    }
    let text_of = |m: &Map<String, J>, name: &str| -> Option<String> {
        match field(m, name) {
            None | Some(J::Null) => Some(String::new()),
            Some(J::String(s)) => Some(s.clone()),
            _ => None,
        }
    };
    let flag = |m: &Map<String, J>, name: &str| -> Option<bool> {
        match field(m, name) {
            None | Some(J::Null) => Some(false),
            Some(J::Bool(b)) => Some(*b),
            _ => None,
        }
    };
    let objects = |m: &Map<String, J>, name: &str| -> Option<Vec<Map<String, J>>> {
        match field(m, name) {
            None | Some(J::Null) => Some(Vec::new()),
            Some(J::Array(a)) => a
                .iter()
                .map(|v| match v {
                    J::Object(o) => Some(o.clone()),
                    J::Null => Some(Map::new()),
                    _ => None,
                })
                .collect(),
            _ => None,
        }
    };
    let number = |m: &Map<String, J>, name: &str| -> Option<i64> {
        match field(m, name) {
            None | Some(J::Null) => Some(0),
            Some(J::Number(n)) => n.as_i64(),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for item in items {
        let m = match item {
            J::Object(m) => m,
            J::Null => Map::new(),
            _ => return None,
        };
        let ports: Vec<J> = objects(&m, "portMappings")?
            .iter()
            .map(|p| Some(json!({"containerport": meta.val(number(p, "containerPort")?), "hostport": meta.val(number(p, "hostPort")?)})))
            .collect::<Option<_>>()?;
        let env: Vec<J> = objects(&m, "environment")?
            .iter()
            .map(|e| Some(json!({"name": meta.val(text_of(e, "name")?), "value": meta.val(text_of(e, "value")?)})))
            .collect::<Option<_>>()?;
        out.push(meta.obj([
            ("name", meta.val(text_of(&m, "name")?)),
            ("image", meta.val(text_of(&m, "image")?)),
            ("cpu", meta.val(text_of(&m, "cpu")?)),
            ("memory", meta.val(text_of(&m, "memory")?)),
            ("essential", meta.val(flag(&m, "essential")?)),
            ("portmappings", list(ports)),
            ("environment", list(env)),
            ("privileged", meta.val(flag(&m, "privileged")?)),
        ]));
    }
    Some(out)
}

fn ecs(m: &Modules) -> J {
    let clusters: Vec<J> = m
        .resources("aws_ecs_cluster")
        .map(|b| {
            let meta = Meta::of(b);
            let settings = match b.block("setting") {
                Some(s) => {
                    let sm = Meta::of(s);
                    let mut enabled = meta.val(false);
                    if equals(s, "name", "containerInsights") {
                        let on = !equals(s, "value", "disabled");
                        enabled = match s.attr("value") {
                            Some(a) => Meta::attr(s, a).val(on),
                            None => sm.val(on),
                        };
                    }
                    sm.obj([("containerinsightsenabled", enabled)])
                }
                None => meta.obj([("containerinsightsenabled", meta.val(false))]),
            };
            meta.obj([("settings", settings)])
        })
        .collect();
    let tasks: Vec<J> = m
        .resources("aws_ecs_task_definition")
        .map(|b| {
            let meta = Meta::of(b);
            let definitions = match b.attr("container_definitions").and_then(|a| resolved(b, a)) {
                Some(Value::String(text)) => {
                    container_definitions(&meta, &text).unwrap_or_default()
                }
                _ => Vec::new(),
            };
            let volumes: Vec<J> = b
                .blocks("volume")
                .map(|v| {
                    let vm = Meta::of(v);
                    let efs = match v.block("efs_volume_configuration") {
                        Some(e) => {
                            let on = equals(e, "transit_encryption", "ENABLED");
                            let enabled = match e.attr("transit_encryption") {
                                Some(a) => Meta::attr(e, a).val(on),
                                None => Meta::of(e).val(on),
                            };
                            Meta::of(e).obj([("transitencryptionenabled", enabled)])
                        }
                        None => vm.obj([("transitencryptionenabled", vm.val(true))]),
                    };
                    vm.obj([("efsvolumeconfiguration", efs)])
                })
                .collect();
            meta.obj([
                ("volumes", J::Array(volumes)),
                ("containerdefinitions", list(definitions)),
            ])
        })
        .collect();
    json!({"clusters": list(clusters), "taskdefinitions": list(tasks)})
}

fn metadata_options(b: &Block) -> J {
    match b.block("metadata_options") {
        Some(o) => Meta::of(o).obj([
            ("httptokens", string(o, "http_tokens", "")),
            ("httpendpoint", string(o, "http_endpoint", "")),
        ]),
        None => Meta::of(b).obj([
            ("httptokens", Meta::of(b).val("")),
            ("httpendpoint", Meta::of(b).val("")),
        ]),
    }
}

fn launch_template(b: &Block) -> J {
    Meta::of(b).obj([(
        "instance",
        Meta::of(b).obj([
            ("metadataoptions", metadata_options(b)),
            ("userdata", string(b, "user_data", "")),
        ]),
    )])
}

fn instances(m: &Modules) -> J {
    let mut out = Vec::new();
    for b in m.resources("aws_instance") {
        let meta = Meta::of(b);
        let mut instance = None;
        if let Some(lt) = b.block("launch_template") {
            let reference = lt
                .attr("name")
                .filter(|a| resolved(lt, a).is_some())
                .or_else(|| lt.attr("id"));
            if let Some(a) = reference.filter(|a| matches!(resolved(lt, a), Some(Value::String(_))))
            {
                for r in m.resources("aws_launch_template") {
                    let name = string(r, "name", "")["value"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    if attr_equals_str(lt, a, &r.id) || attr_equals_str(lt, a, &name) {
                        instance = Some(launch_template(r)["instance"].clone());
                        break;
                    }
                }
            }
        }
        let mut instance = instance.unwrap_or_else(|| {
            meta.obj([
                ("metadataoptions", metadata_options(b)),
                ("userdata", string(b, "user_data", "")),
            ])
        });
        let root = match b.block("root_block_device") {
            Some(r) => Meta::of(r).obj([("encrypted", bool_of(r, r.attr("encrypted"), b, false))]),
            None => meta.obj([("encrypted", meta.val(false))]),
        };
        instance["rootblockdevice"] = root;
        let ebs: Vec<J> = b
            .blocks("ebs_block_device")
            .map(|e| Meta::of(e).obj([("encrypted", bool_of(e, e.attr("encrypted"), b, false))]))
            .collect();
        if !ebs.is_empty() {
            instance["ebsblockdevices"] = J::Array(ebs);
        }
        out.push(instance);
    }
    list(out)
}

fn launch_configurations(m: &Modules) -> J {
    list(
        m.resources("aws_launch_configuration")
            .map(|b| {
                let meta = Meta::of(b);
                let root = match b.block("root_block_device") {
                    Some(r) => Meta::of(r).obj([("encrypted", boolean(r, "encrypted", false))]),
                    None => meta.obj([("encrypted", meta.val(false))]),
                };
                let ebs: Vec<J> = b
                    .blocks("ebs_block_device")
                    .map(|e| Meta::of(e).obj([("encrypted", boolean(e, "encrypted", false))]))
                    .collect();
                let mut user_data = meta.val("");
                if b.attr("user_data").is_some() {
                    user_data = string(b, "user_data", "");
                } else if let Some(a) = b.attr("user_data_base64")
                    && let Some(Value::String(text)) = resolved(b, a)
                {
                    match go_base64(&text).map(String::from_utf8) {
                        Some(Ok(decoded)) => user_data = Meta::attr(b, a).val(decoded),
                        Some(Err(_)) => unsure(),
                        None => {}
                    }
                }
                meta.obj([
                    ("name", string(b, "name", "")),
                    (
                        "associatepublicip",
                        boolean(b, "associate_public_ip_address", false),
                    ),
                    ("rootblockdevice", root),
                    ("ebsblockdevices", list(ebs)),
                    ("metadataoptions", metadata_options(b)),
                    ("userdata", user_data),
                ])
            })
            .collect(),
    )
}

fn vpcs(m: &Modules) -> J {
    let mut out = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for (typ, default) in [("aws_default_vpc", true), ("aws_vpc", false)] {
            for b in one.resources(typ) {
                let mut flow_logs = false;
                for flow in m.resources("aws_flow_log") {
                    let Some(a) = flow.attr("vpc_id") else {
                        continue;
                    };
                    if attr_equals_str(flow, a, &b.id)
                        || m.referenced(a, flow).is_some_and(|r| r.id == b.id)
                    {
                        flow_logs = true;
                        break;
                    }
                }
                let meta = Meta::of(b);
                out.push(meta.obj([
                    ("id", meta.clone().unresolved().val("")),
                    ("isdefault", meta.val(default)),
                    ("flowlogsenabled", meta.val(flow_logs)),
                ]));
            }
        }
    }
    list(out)
}

fn sg_rule(b: &Block) -> J {
    let mut cidrs = strings(b, "cidr_blocks");
    cidrs.extend(strings(b, "ipv6_cidr_blocks"));
    let mut protocol = string(b, "protocol", "");
    if let Some(a) = b.attr("protocol")
        && let Some(v) = resolved(b, a).filter(is_number)
    {
        protocol = Meta::attr(b, a).val((as_number(&v) as i64).to_string());
    }
    Meta::of(b).obj([
        ("description", string(b, "description", "")),
        ("cidrs", list(cidrs)),
        ("fromport", int(b, "from_port", -1)),
        ("toport", int(b, "to_port", -1)),
        ("protocol", protocol),
    ])
}

fn single_sg_rule(b: &Block) -> J {
    let mut cidrs = Vec::new();
    for name in ["cidr_ipv4", "cidr_ipv6"] {
        if b.attr(name).is_some() {
            cidrs.push(string(b, name, ""));
        }
    }
    Meta::of(b).obj([
        ("description", string(b, "description", "")),
        ("cidrs", list(cidrs)),
        ("fromport", int(b, "from_port", -1)),
        ("toport", int(b, "to_port", -1)),
        ("protocol", string(b, "ip_protocol", "")),
    ])
}

fn security_groups(m: &Modules) -> J {
    let mut orphans = Orphans::new(m, &["aws_security_group_rule"]);
    let mut out = Vec::new();
    for b in m.resources("aws_security_group") {
        let mut ingress: Vec<J> = b.blocks("ingress").map(sg_rule).collect();
        let mut egress: Vec<J> = b.blocks("egress").map(sg_rule).collect();
        for r in m.referencing(b, "aws_security_group_rule", "security_group_id") {
            orphans.resolve(&r.id);
            if equals(r, "type", "ingress") {
                ingress.push(sg_rule(r));
            } else if equals(r, "type", "egress") {
                egress.push(sg_rule(r));
            }
        }
        for r in m.referencing(
            b,
            "aws_vpc_security_group_ingress_rule",
            "security_group_id",
        ) {
            orphans.resolve(&r.id);
            ingress.push(single_sg_rule(r));
        }
        for r in m.referencing(b, "aws_vpc_security_group_egress_rule", "security_group_id") {
            orphans.resolve(&r.id);
            egress.push(single_sg_rule(r));
        }
        out.push(Meta::of(b).obj([
            (
                "description",
                string(b, "description", "Managed by Terraform"),
            ),
            ("ingressrules", list(ingress)),
            ("egressrules", list(egress)),
            ("vpcid", string(b, "vpc_id", "")),
        ]));
    }
    let (mut ingress, mut egress) = (Vec::new(), Vec::new());
    let mut any = false;
    for r in orphans.orphans() {
        any = true;
        if equals(r, "type", "ingress") {
            ingress.push(sg_rule(r));
        } else if equals(r, "type", "egress") {
            egress.push(sg_rule(r));
        }
    }
    if any {
        let none = Meta::none();
        out.push(none.obj([
            ("description", none.val("")),
            ("ingressrules", list(ingress)),
            ("egressrules", list(egress)),
            ("isdefault", none.clone().unresolved().val(false)),
            ("vpcid", none.clone().unresolved().val("")),
        ]));
    }
    list(out)
}

fn nacl_rule(b: &Block) -> J {
    let meta = Meta::of(b);
    let kind = match b.attr("egress") {
        Some(a) if resolved(b, a).is_some_and(|v| is_true(&v)) => Meta::attr(b, a).val("egress"),
        Some(a) => Meta::attr(b, a).val("ingress"),
        None => meta.val("ingress"),
    };
    let mut cidrs = Vec::new();
    for name in ["cidr_block", "ipv6_cidr_block"] {
        if b.attr(name).is_some() {
            cidrs.push(string(b, name, ""));
        }
    }
    meta.obj([
        ("type", kind),
        ("action", string(b, "rule_action", "")),
        ("protocol", string(b, "protocol", "")),
        ("cidrs", list(cidrs)),
        ("fromport", int(b, "from_port", -1)),
        ("toport", int(b, "to_port", -1)),
    ])
}

fn network_acls(m: &Modules) -> J {
    let mut orphans = Orphans::new(m, &["aws_network_acl_rule"]);
    let mut out = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for b in one.resources("aws_network_acl") {
            let rules: Vec<J> = one
                .referencing(b, "aws_network_acl_rule", "network_acl_id")
                .into_iter()
                .map(|r| {
                    orphans.resolve(&r.id);
                    nacl_rule(r)
                })
                .collect();
            out.push(Meta::of(b).obj([
                ("rules", list(rules)),
                ("isdefaultrule", Meta::of(b).val(false)),
            ]));
        }
    }
    let rules: Vec<J> = orphans.orphans().map(nacl_rule).collect();
    if !rules.is_empty() {
        let none = Meta::none();
        out.push(none.obj([
            ("rules", J::Array(rules)),
            ("isdefaultrule", none.val(false)),
        ]));
    }
    list(out)
}

fn ec2(m: &Modules) -> J {
    let subnets: Vec<J> = m
        .resources("aws_subnet")
        .map(|b| {
            Meta::of(b).obj([(
                "mappubliciponlaunch",
                boolean(b, "map_public_ip_on_launch", false),
            )])
        })
        .collect();
    let mut volumes = Vec::new();
    for module in m.0 {
        for b in Modules(std::slice::from_ref(module)).resources("aws_ebs_volume") {
            let mut key = string(b, "kms_key_id", "");
            if b.attr("kms_key_id")
                .is_some_and(|a| is_reference_to(a, "aws_kms_key"))
            {
                key = kms_name(module, b, b.attr("kms_key_id"), key);
            }
            let meta = Meta::of(b);
            volumes.push(meta.obj([(
                "encryption",
                meta.obj([
                    ("enabled", boolean(b, "encrypted", false)),
                    ("kmskeyid", key),
                ]),
            )]));
        }
    }
    let amis: Vec<J> = m
        .datas("aws_ami")
        .map(|b| Meta::of(b).obj([("owners", list(strings(b, "owners")))]))
        .collect();
    json!({
        "instances": instances(m),
        "launchconfigurations": launch_configurations(m),
        "launchtemplates": list(m.resources("aws_launch_template").map(launch_template).collect()),
        "vpcs": vpcs(m),
        "securitygroups": security_groups(m),
        "networkacls": network_acls(m),
        "subnets": list(subnets),
        "volumes": list(volumes),
        "requestedamis": list(amis),
    })
}

fn efs(m: &Modules) -> J {
    list(
        m.resources("aws_efs_file_system")
            .map(|b| Meta::of(b).obj([("encrypted", boolean(b, "encrypted", false))]))
            .collect(),
    )
}

/// `Attribute.Contains` for a string: substring of a string, or an equal list element.
fn contains(b: &Block, a: &Attr, want: &str) -> bool {
    match resolved(b, a) {
        Some(Value::String(s)) => s.contains(want),
        Some(Value::List(_, items) | Value::Tuple(items)) => items.iter().any(|i| match i {
            Value::String(s) => s == want,
            Value::Unknown | Value::Null(_) => false,
            _ => {
                unsure();
                false
            }
        }),
        Some(Value::Map(..) | Value::Object(_)) | Some(Value::Set(..)) => {
            unsure();
            false
        }
        _ => false,
    }
}

fn eks(m: &Modules) -> J {
    list(
        m.resources("aws_eks_cluster")
            .map(|b| {
                let meta = Meta::of(b);
                let names = [
                    "api",
                    "audit",
                    "authenticator",
                    "controllerManager",
                    "scheduler",
                ];
                let keys = [
                    "api",
                    "audit",
                    "authenticator",
                    "controllermanager",
                    "scheduler",
                ];
                let logging = match b.attr("enabled_cluster_log_types") {
                    Some(a) => {
                        let am = Meta::attr(b, a);
                        let types: Vec<String> = strings_of(b, a)
                            .iter()
                            .map(|j| j["value"].as_str().unwrap_or_default().to_string())
                            .collect();
                        am.obj(names.iter().zip(keys).map(|(n, k)| {
                            (
                                k,
                                if types.iter().any(|t| t == n) {
                                    am.val(true)
                                } else {
                                    meta.val(false)
                                },
                            )
                        }))
                    }
                    None => meta.obj(keys.map(|k| (k, meta.val(false)))),
                };
                let encryption = match b.block("encryption_config") {
                    Some(e) => {
                        let em = Meta::of(e);
                        let secrets = match e.attr("resources") {
                            Some(a) if contains(e, a, "secrets") => Meta::attr(e, a).val(true),
                            _ => meta.val(false),
                        };
                        let key = match e.block("provider") {
                            Some(p) => string(p, "key_arn", ""),
                            None => meta.val(""),
                        };
                        em.obj([("secrets", secrets), ("kmskeyid", key)])
                    }
                    None => meta.obj([("secrets", meta.val(false)), ("kmskeyid", meta.val(""))]),
                };
                let (mut public, mut cidrs) = (meta.val(true), Vec::new());
                if let Some(v) = b.block("vpc_config") {
                    public = boolean(v, "endpoint_public_access", true);
                    cidrs = strings(v, "public_access_cidrs");
                    if cidrs.is_empty() {
                        cidrs.push(Meta::of(v).val("0.0.0.0/0"));
                    }
                }
                meta.obj([
                    ("logging", logging),
                    ("encryption", encryption),
                    ("publicaccessenabled", public),
                    ("publicaccesscidrs", list(cidrs)),
                ])
            })
            .collect(),
    )
}

fn elasticache(m: &Modules) -> J {
    let clusters: Vec<J> = m
        .resources("aws_elasticache_cluster")
        .map(|b| {
            Meta::of(b).obj([
                ("engine", string(b, "engine", "")),
                ("nodetype", string(b, "node_type", "")),
                (
                    "snapshotretentionlimit",
                    int(b, "snapshot_retention_limit", 0),
                ),
            ])
        })
        .collect();
    let groups: Vec<J> = m
        .resources("aws_elasticache_replication_group")
        .map(|b| {
            Meta::of(b).obj([
                (
                    "transitencryptionenabled",
                    boolean(b, "transit_encryption_enabled", false),
                ),
                (
                    "atrestencryptionenabled",
                    boolean(b, "at_rest_encryption_enabled", false),
                ),
            ])
        })
        .collect();
    let sgs: Vec<J> = m
        .resources("aws_elasticache_security_group")
        .map(|b| {
            Meta::of(b).obj([(
                "description",
                string(b, "description", "Managed by Terraform"),
            )])
        })
        .collect();
    json!({"clusters": list(clusters), "replicationgroups": list(groups), "securitygroups": list(sgs)})
}

fn domains(m: &Modules) -> J {
    list(
        m.resources("aws_opensearch_domain")
            .map(|b| {
                let meta = Meta::of(b);
                let mut log_meta = meta.clone();
                let mut audit = meta.val(false);
                let mut log_arn = meta.val("");
                for l in b.blocks("log_publishing_options") {
                    log_meta = Meta::of(l);
                    log_arn = string_of(l, l.attr("cloudwatch_log_group_arn"), b, "");
                    let enabled = boolean(l, "enabled", true);
                    if equals(l, "log_type", "AUDIT_LOGS") {
                        audit = enabled;
                    }
                }
                let transit = match b.block("node_to_node_encryption") {
                    Some(t) => Meta::of(t).obj([("enabled", boolean(t, "enabled", false))]),
                    None => meta.obj([("enabled", meta.val(false))]),
                };
                let master = match b.block("cluster_config") {
                    Some(c) => boolean(c, "dedicated_master_enabled", false),
                    None => meta.val(false),
                };
                let rest = match b.block("encrypt_at_rest") {
                    Some(e) => Meta::of(e).obj([
                        ("enabled", boolean(e, "enabled", false)),
                        ("kmskeyid", string_of(e, e.attr("kms_key_id"), b, "")),
                    ]),
                    None => meta.obj([("enabled", meta.val(false)), ("kmskeyid", meta.val(""))]),
                };
                let endpoint = match b.block("domain_endpoint_options") {
                    Some(e) => Meta::of(e).obj([
                        ("enforcehttps", boolean(e, "enforce_https", true)),
                        ("tlspolicy", string(e, "tls_security_policy", "")),
                    ]),
                    None => meta.obj([
                        ("enforcehttps", meta.val(false)),
                        ("tlspolicy", meta.val("")),
                    ]),
                };
                meta.obj([
                    ("domainname", string(b, "domain_name", "")),
                    ("accesspolicies", string(b, "access_policies", "")),
                    ("dedicatedmasterenabled", master),
                    ("vpcid", meta.val("")),
                    (
                        "logpublishing",
                        log_meta.obj([("auditenabled", audit), ("cloudwatchloggrouparn", log_arn)]),
                    ),
                    ("transitencryption", transit),
                    ("atrestencryption", rest),
                    (
                        "servicesoftwareoptions",
                        meta.obj([
                            ("currentversion", meta.val("")),
                            ("newversion", meta.val("")),
                            ("updateavailable", meta.val(false)),
                            ("updatestatus", meta.val("")),
                        ]),
                    ),
                    ("endpoint", endpoint),
                ])
            })
            .collect(),
    )
}

fn listener(b: &Block, kind: &str) -> J {
    let meta = Meta::of(b);
    let protocol = if kind == "application" {
        string(b, "protocol", "HTTP")
    } else {
        meta.val("")
    };
    let actions: Vec<J> = b
        .blocks("default_action")
        .map(|a| Meta::of(a).obj([("type", string(a, "type", ""))]))
        .collect();
    meta.obj([
        ("protocol", protocol),
        ("tlspolicy", string(b, "ssl_policy", "")),
        ("defaultactions", list(actions)),
    ])
}

fn load_balancers(m: &Modules) -> J {
    let mut orphans = Orphans::new(m, &["aws_lb_listener", "aws_alb_listener"]);
    let mut out = Vec::new();
    for typ in ["aws_lb", "aws_alb"] {
        for b in m.resources(typ) {
            let kind = string(b, "load_balancer_type", "application");
            let kind_text = kind["value"].as_str().unwrap_or_default().to_string();
            let mut listeners = Vec::new();
            for l in m
                .referencing(b, "aws_lb_listener", "load_balancer_arn")
                .into_iter()
                .chain(m.referencing(b, "aws_alb_listener", "load_balancer_arn"))
            {
                orphans.resolve(&l.id);
                listeners.push(listener(l, &kind_text));
            }
            out.push(Meta::of(b).obj([
                ("type", kind),
                (
                    "dropinvalidheaderfields",
                    boolean(b, "drop_invalid_header_fields", false),
                ),
                ("internal", boolean(b, "internal", false)),
                ("listeners", list(listeners)),
            ]));
        }
    }
    for b in m.resources("aws_elb") {
        let meta = Meta::of(b);
        out.push(meta.obj([
            ("type", meta.val("classic")),
            ("dropinvalidheaderfields", meta.val(false)),
            ("internal", boolean(b, "internal", false)),
        ]));
    }
    let listeners: Vec<J> = orphans
        .orphans()
        .map(|l| listener(l, "application"))
        .collect();
    if !listeners.is_empty() {
        let none = Meta::none();
        out.push(none.obj([
            ("type", none.val("application")),
            ("dropinvalidheaderfields", none.val(false)),
            ("internal", none.val(false)),
            ("listeners", J::Array(listeners)),
        ]));
    }
    list(out)
}

fn lambda(m: &Modules) -> J {
    let mut orphans = Orphans::new(m, &["aws_lambda_permission"]);
    let permission = |p: &Block| {
        let mut source = string(p, "source_arn", "");
        if let Some(a) = p.attr("source_arn")
            && let Some(r) = references(a).first()
        {
            source = Meta::attr(p, a).val(r.name.clone());
        }
        Meta::of(p).obj([
            ("principal", string(p, "principal", "")),
            ("sourcearn", source),
        ])
    };
    let mut out = Vec::new();
    for f in m.resources("aws_lambda_function") {
        let mut permissions = Vec::new();
        for module in m.0 {
            for p in Modules(std::slice::from_ref(module)).resources("aws_lambda_permission") {
                let target = p
                    .attr("function_name")
                    .and_then(|a| Modules::referenced_in(module, a, p));
                if target.is_some_and(|t| t.id == f.id) {
                    permissions.push(permission(p));
                    orphans.resolve(&p.id);
                }
            }
        }
        let tracing = match f.block("tracing_config") {
            Some(t) => Meta::of(t).obj([("mode", string(t, "mode", ""))]),
            None => Meta::of(f).obj([("mode", Meta::of(f).val(""))]),
        };
        out.push(Meta::of(f).obj([("tracing", tracing), ("permissions", list(permissions))]));
    }
    let permissions: Vec<J> = orphans.orphans().map(permission).collect();
    if !permissions.is_empty() {
        let none = Meta::none();
        out.push(none.obj([
            ("tracing", none.obj([("mode", none.val(""))])),
            ("permissions", J::Array(permissions)),
        ]));
    }
    list(out)
}

fn misc_aws(m: &Modules) -> Vec<(&'static str, J)> {
    let emr: Vec<J> = m
        .resources("aws_emr_security_configuration")
        .map(|b| {
            Meta::of(b).obj([
                ("name", string(b, "name", "")),
                ("configuration", string(b, "configuration", "")),
            ])
        })
        .collect();
    let streams: Vec<J> = m
        .resources("aws_kinesis_stream")
        .map(|b| {
            Meta::of(b).obj([(
                "encryption",
                Meta::of(b).obj([
                    ("type", string(b, "encryption_type", "NONE")),
                    ("kmskeyid", string(b, "kms_key_id", "")),
                ]),
            )])
        })
        .collect();
    let keys: Vec<J> = m
        .resources("aws_kms_key")
        .map(|b| {
            Meta::of(b).obj([
                ("usage", string(b, "key_usage", "ENCRYPT_DECRYPT")),
                ("rotationenabled", boolean(b, "enable_key_rotation", false)),
            ])
        })
        .collect();
    vec![
        ("elb", json!({"loadbalancers": load_balancers(m)})),
        ("emr", json!({"securityconfiguration": list(emr)})),
        ("kinesis", json!({"streams": list(streams)})),
        ("kms", json!({"keys": list(keys)})),
        ("lambda", json!({"functions": lambda(m)})),
    ]
}

fn mq_msk_neptune(m: &Modules) -> Vec<(&'static str, J)> {
    let brokers: Vec<J> = m
        .resources("aws_mq_broker")
        .map(|b| {
            let meta = Meta::of(b);
            let logging = match b.block("logs") {
                Some(l) => Meta::of(l).obj([
                    ("general", boolean(l, "general", false)),
                    ("audit", boolean(l, "audit", false)),
                ]),
                None => meta.obj([("general", meta.val(false)), ("audit", meta.val(false))]),
            };
            meta.obj([
                ("publicaccess", boolean(b, "publicly_accessible", false)),
                ("logging", logging),
            ])
        })
        .collect();
    let clusters: Vec<J> = m
        .resources("aws_msk_cluster")
        .map(|b| {
            let meta = Meta::of(b);
            let mut transit = meta.obj([("clientbroker", meta.val("TLS_PLAINTEXT"))]);
            let mut rest = meta.obj([("kmskeyarn", meta.val("")), ("enabled", meta.val(false))]);
            if let Some(e) = b.block("encryption_info") {
                if let Some(t) = e.block("encryption_in_transit") {
                    let broker = match t.attr("client_broker") {
                        Some(_) => string(t, "client_broker", "TLS"),
                        None => transit["clientbroker"].clone(),
                    };
                    transit = Meta::of(t).obj([("clientbroker", broker)]);
                }
                if let Some(a) = e.attr("encryption_at_rest_kms_key_arn") {
                    let am = Meta::attr(e, a);
                    rest = am.obj([
                        ("kmskeyarn", string(e, "encryption_at_rest_kms_key_arn", "")),
                        ("enabled", am.val(true)),
                    ]);
                }
            }
            let sink = |parent: Option<&Block>, name: &str| match parent.and_then(|p| p.block(name))
            {
                Some(s) => Meta::of(s).obj([("enabled", boolean(s, "enabled", false))]),
                None => meta.obj([("enabled", meta.val(false))]),
            };
            let (mut log_meta, mut broker_meta, mut broker) = (meta.clone(), meta.clone(), None);
            if let Some(l) = b.block("logging_info") {
                log_meta = Meta::of(l);
                if let Some(bl) = l.block("broker_logs") {
                    broker_meta = Meta::of(bl);
                    broker = Some(bl);
                }
            }
            let broker = broker_meta.obj([
                ("s3", sink(broker, "s3")),
                ("cloudwatch", sink(broker, "cloudwatch_logs")),
                ("firehose", sink(broker, "firehose")),
            ]);
            meta.obj([
                ("encryptionintransit", transit),
                ("encryptionatrest", rest),
                ("logging", log_meta.obj([("broker", broker)])),
            ])
        })
        .collect();
    let neptune: Vec<J> = m
        .resources("aws_neptune_cluster")
        .map(|b| {
            let meta = Meta::of(b);
            let logging = match b.attr("enable_cloudwatch_logs_exports") {
                Some(a) => {
                    let am = Meta::attr(b, a);
                    let audit = if contains(b, a, "audit") {
                        am.val(true)
                    } else {
                        meta.val(false)
                    };
                    am.obj([("audit", audit)])
                }
                None => meta.obj([("audit", meta.val(false))]),
            };
            meta.obj([
                ("logging", logging),
                ("storageencrypted", boolean(b, "storage_encrypted", false)),
                ("kmskeyid", string(b, "kms_key_arn", "")),
            ])
        })
        .collect();
    vec![
        ("mq", json!({"brokers": list(brokers)})),
        ("msk", json!({"clusters": list(clusters)})),
        ("neptune", json!({"clusters": list(neptune)})),
    ]
}

fn rds(m: &Modules) -> J {
    let never = "0001-01-01T00:00:00Z";
    let perf = |b: &Block| {
        Meta::of(b).obj([
            ("enabled", boolean(b, "performance_insights_enabled", false)),
            ("kmskeyid", string(b, "performance_insights_kms_key_id", "")),
        ])
    };
    let encryption = |b: &Block| {
        Meta::of(b).obj([
            ("encryptstorage", boolean(b, "storage_encrypted", false)),
            ("kmskeyid", string(b, "kms_key_id", "")),
        ])
    };
    let instances: Vec<J> = m
        .resources("aws_db_instance")
        .map(|b| {
            let meta = Meta::of(b);
            let replica = b.attr("replicate_source_db");
            let source = replica
                .and_then(|a| m.referenced(a, b))
                .map_or_else(String::new, |r| r.id.clone());
            let tags: Vec<J> = b.blocks("tags").map(|t| Meta::of(t).obj([])).collect();
            meta.obj([
                (
                    "backupretentionperioddays",
                    int(b, "backup_retention_period", 0),
                ),
                ("replicationsourcearn", meta.val(source)),
                ("performanceinsights", perf(b)),
                ("encryption", encryption(b)),
                ("publicaccess", boolean(b, "publicly_accessible", false)),
                ("engine", string(b, "engine", "aurora")),
                (
                    "iamauthenabled",
                    boolean(b, "iam_database_authentication_enabled", false),
                ),
                (
                    "deletionprotection",
                    boolean(b, "deletion_protection", false),
                ),
                ("dbinstancearn", string(b, "arn", "")),
                ("storageencrypted", boolean(b, "storage_encrypted", true)),
                ("dbinstanceidentifier", string(b, "identifier", "")),
                ("taglist", list(tags)),
                (
                    "enabledcloudwatchlogsexports",
                    list(strings(b, "enabled_cloudwatch_logs_exports")),
                ),
                ("engineversion", string(b, "engine_version", "")),
                (
                    "autominorversionupgrade",
                    boolean(b, "auto_minor_version_upgrade", false),
                ),
                ("multiaz", boolean(b, "multi_az", false)),
                (
                    "publiclyaccessible",
                    boolean(b, "publicly_accessible", false),
                ),
                ("latestrestorabletime", meta.clone().unresolved().val(never)),
                (
                    "readreplicadbinstanceidentifiers",
                    list(strings(b, "replicate_source_db")),
                ),
            ])
        })
        .collect();
    let clusters: Vec<J> = m
        .resources("aws_rds_cluster")
        .map(|b| {
            let meta = Meta::of(b);
            meta.obj([
                (
                    "backupretentionperioddays",
                    int(b, "backup_retention_period", 1),
                ),
                (
                    "replicationsourcearn",
                    string(b, "replication_source_identifier", ""),
                ),
                ("performanceinsights", perf(b)),
                ("encryption", encryption(b)),
                ("publicaccess", meta.val(false)),
                ("engine", string(b, "engine", "aurora")),
                ("latestrestorabletime", meta.clone().unresolved().val(never)),
                ("availabilityzones", list(strings(b, "availability_zones"))),
                (
                    "deletionprotection",
                    boolean(b, "deletion_protection", false),
                ),
            ])
        })
        .collect();
    let classic: Vec<J> =
        m.0.iter()
            .flat_map(|module| {
                let one = Modules(std::slice::from_ref(module));
                [
                    "aws_redshift_security_group",
                    "aws_elasticache_security_group",
                ]
                .into_iter()
                .flat_map(move |t| {
                    one.resources(t)
                        .map(|b| Meta::of(b).obj([]))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
            })
            .collect();
    let classic = if classic.is_empty() {
        J::Null
    } else {
        json!({"dbsecuritygroups": classic})
    };
    json!({"instances": list(instances), "clusters": list(clusters), "classic": classic})
}

/// `applyForBucketRelatedResource`: the first resource of `typ` naming or referencing the bucket.
fn bucket_related<'a>(m: &Modules<'a>, bucket: &Block, typ: &'a str) -> Option<&'a Block> {
    let name = string(bucket, "bucket", "")["value"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    m.resources(typ).find(|r| {
        let Some(a) = r.attr("bucket") else {
            return false;
        };
        if matches!(resolved(r, a), Some(Value::String(_)))
            && (attr_equals_str(r, a, &bucket.id) || attr_equals_str(r, a, &name))
        {
            return true;
        }
        m.referenced(a, r).is_some_and(|b| b.id == bucket.id)
    })
}

/// `GetNestedAttribute`: the attribute, or the block a default belongs to.
fn nested<'a>(b: &'a Block, path: &[&str], name: &str) -> (Option<&'a Attr>, &'a Block) {
    let mut working = b;
    for step in path {
        match working.block(step) {
            Some(next) => working = next,
            None => return (None, working),
        }
    }
    match working.attr(name) {
        Some(a) => (Some(a), working),
        None => (None, b),
    }
}

fn s3_encryption(root: &Block, sse: &Block) -> J {
    let path = ["rule", "apply_server_side_encryption_by_default"];
    let (algo, parent) = nested(sse, &path, "sse_algorithm");
    let owner = if algo.is_some() { parent } else { sse };
    let enabled = match algo.map(|a| (a, resolved(parent, a))) {
        Some((a, Some(Value::String(s)))) => Meta::attr(parent, a).val(matches!(
            s.as_str(),
            "AES256" | "aws:fsx" | "aws:backup" | "aws:kms" | "aws:kms:dsse"
        )),
        _ => Meta::of(parent).val(false),
    };
    let _ = owner;
    let algorithm = string_of(parent, algo, parent, "");
    let (key, key_parent) = nested(sse, &path, "kms_master_key_id");
    Meta::of(root).obj([
        ("enabled", enabled),
        ("algorithm", algorithm),
        ("kmskeyid", string_of(key_parent, key, key_parent, "")),
    ])
}

fn s3(m: &Modules) -> J {
    let mut buckets: Vec<(String, J)> = Vec::new();
    for b in m.resources("aws_s3_bucket") {
        let meta = Meta::of(b);
        let encryption = match b.block("server_side_encryption_configuration") {
            Some(sse) => s3_encryption(b, sse),
            None => {
                match bucket_related(m, b, "aws_s3_bucket_server_side_encryption_configuration") {
                    Some(r) => s3_encryption(r, r),
                    None => meta.obj([
                        ("enabled", meta.val(false)),
                        ("kmskeyid", meta.val("")),
                        ("algorithm", meta.val("")),
                    ]),
                }
            }
        };
        let versioning = match bucket_related(m, b, "aws_s3_bucket_versioning") {
            Some(r) => {
                let rm = Meta::of(r);
                let (mut enabled, mut mfa) = (rm.val(false), rm.val(false));
                if let Some(c) = r.block("versioning_configuration") {
                    if let Some(a) = c.attr("status") {
                        enabled = Meta::attr(c, a).val(attr_equals_str(c, a, "Enabled"));
                    }
                    if let Some(a) = c.attr("mfa_delete") {
                        mfa = Meta::attr(c, a).val(attr_equals_str(c, a, "Enabled"));
                    }
                }
                rm.obj([("enabled", enabled), ("mfadelete", mfa)])
            }
            None => {
                let (mut enabled, mut mfa) = (meta.val(false), meta.val(false));
                if let Some(lock) = b.block("object_lock_configuration") {
                    enabled = match lock.attr("object_lock_enabled") {
                        None => Meta::of(lock).val(true),
                        Some(a) if attr_equals_str(lock, a, "Enabled") => {
                            Meta::attr(lock, a).val(true)
                        }
                        Some(_) => J::Null,
                    };
                }
                if let Some(v) = b.block("versioning") {
                    enabled = boolean(v, "enabled", true);
                    mfa = boolean(v, "mfa_delete", false);
                }
                meta.obj([("enabled", enabled), ("mfadelete", mfa)])
            }
        };
        let target = |owner: &Block| {
            let mut t = string(owner, "target_bucket", "");
            if let Some(a) = owner.attr("target_bucket")
                && let Some(r) = m.referenced(a, owner)
            {
                t = Meta::attr(owner, a).val(full_name(r));
            }
            t
        };
        let logging = if let Some(l) = b.block("logging") {
            Meta::of(l).obj([
                ("enabled", Meta::of(l).val(true)),
                ("targetbucket", target(l)),
            ])
        } else if let Some(r) = bucket_related(m, b, "aws_s3_bucket_logging") {
            let enabled = match r.attr("target_bucket") {
                Some(a) => Meta::attr(r, a).val(true),
                None => Meta::of(r).val(false),
            };
            Meta::of(r).obj([("enabled", enabled), ("targetbucket", target(r))])
        } else {
            meta.obj([("enabled", meta.val(false)), ("targetbucket", meta.val(""))])
        };
        let acl_resource = bucket_related(m, b, "aws_s3_bucket_acl");
        let acl = if matches!(
            b.attr("acl").and_then(|a| resolved(b, a)),
            Some(Value::String(_))
        ) {
            string(b, "acl", "private")
        } else if let Some(r) = acl_resource {
            string(r, "acl", "private")
        } else {
            meta.val("private")
        };
        let grants: Vec<J> = match acl_resource {
            Some(r) => r
                .block("access_control_policy")
                .into_iter()
                .flat_map(|p| p.blocks("grant"))
                .map(|g| {
                    let grantee = g.block("grantee").map_or(J::Null, |e| {
                        Meta::of(e).obj([
                            ("type", string(e, "type", "")),
                            ("uri", string(e, "uri", "")),
                        ])
                    });
                    Meta::of(g).obj([
                        ("permissions", json!([string(g, "permission", "")])),
                        ("grantee", grantee),
                    ])
                })
                .collect(),
            None => b
                .blocks("grant")
                .map(|g| {
                    Meta::of(g).obj([
                        ("permissions", list(strings(g, "permissions"))),
                        (
                            "grantee",
                            Meta::of(g).obj([
                                ("type", string(g, "type", "")),
                                ("uri", string(g, "uri", "")),
                            ]),
                        ),
                    ])
                })
                .collect(),
        };
        let bucket = meta.obj([
            ("name", string(b, "bucket", "")),
            ("encryption", encryption),
            ("versioning", versioning),
            ("logging", logging),
            ("acl", acl),
            ("grants", list(grants)),
            ("bucketlocation", string(b, "region", "")),
        ]);
        buckets.push((b.id.clone(), bucket));
    }
    for p in m.resources("aws_s3_bucket_public_access_block") {
        let block = Meta::of(p).obj([
            ("blockpublicacls", boolean(p, "block_public_acls", false)),
            (
                "blockpublicpolicy",
                boolean(p, "block_public_policy", false),
            ),
            ("ignorepublicacls", boolean(p, "ignore_public_acls", false)),
            (
                "restrictpublicbuckets",
                boolean(p, "restrict_public_buckets", false),
            ),
        ]);
        let Some(a) = p.attr("bucket") else { continue };
        if let Some(r) = m.referenced(a, p)
            && let Some((_, bucket)) = buckets.iter_mut().find(|(id, _)| *id == r.id)
        {
            bucket["publicaccessblock"] = block;
            continue;
        }
        if let Some(Value::String(name)) = resolved(p, a) {
            for (id, bucket) in &mut buckets {
                let named = bucket["name"]["unresolvable"] != true
                    && bucket["name"]["value"] == name.as_str();
                if attr_equals_str(p, a, id) || named {
                    bucket["publicaccessblock"] = block.clone();
                }
            }
        }
    }
    list(buckets.into_iter().map(|(_, b)| b).collect())
}

fn sqs(m: &Modules) -> J {
    let mut queues: Vec<(String, J)> = Vec::new();
    let policy_doc = |d: &Block| convert_document(d).ok();
    for b in m.resources("aws_sqs_queue") {
        let meta = Meta::of(b);
        let mut policies = Vec::new();
        let attr = b.attr("policy");
        match attr.map(|a| (a, resolved(b, a))) {
            Some((a, Some(Value::String(text)))) => {
                let am = Meta::attr(b, a);
                match m.by_id(&text) {
                    None => {
                        if let Ok(doc) = parse_document(&text) {
                            policies.push(am.obj([
                                ("name", am.val("")),
                                ("document", doc.rego(&am)),
                                ("builtin", am.val(false)),
                            ]));
                        }
                    }
                    Some(d) if d.kind == "data" && d.type_label() == "aws_iam_policy_document" => {
                        if let Some(doc) = policy_doc(d) {
                            policies.push(am.obj([
                                ("name", am.val("")),
                                ("document", doc.rego(&Meta::of(d))),
                                ("builtin", am.val(false)),
                            ]));
                        }
                    }
                    Some(_) => {}
                }
            }
            _ => {
                if let Some(d) = attr.and_then(|a| m.referenced(a, b))
                    && d.kind == "data"
                    && d.type_label() == "aws_iam_policy_document"
                    && let Some(doc) = policy_doc(d)
                {
                    let dm = Meta::of(d);
                    policies.push(dm.obj([
                        ("name", dm.val("")),
                        ("document", doc.rego(&dm)),
                        ("builtin", dm.val(false)),
                    ]));
                }
            }
        }
        queues.push((
            b.id.clone(),
            meta.obj([
                ("queueurl", meta.val("")),
                (
                    "encryption",
                    meta.obj([
                        (
                            "managedencryption",
                            boolean(b, "sqs_managed_sse_enabled", false),
                        ),
                        ("kmskeyid", string(b, "kms_master_key_id", "")),
                    ]),
                ),
                ("policies", list(policies)),
            ]),
        ));
    }
    for p in m.resources("aws_sqs_queue_policy") {
        let pm = Meta::of(p);
        let mut doc_meta = pm.clone();
        let mut doc = Document::default();
        let attr = p.attr("policy");
        match attr.map(|a| (a, resolved(p, a))) {
            Some((a, Some(Value::String(text)))) => match m.by_id(&text) {
                None => match parse_document(&text) {
                    Ok(d) => {
                        doc = d;
                        doc_meta = Meta::attr(p, a);
                    }
                    Err(()) => continue,
                },
                Some(d) if d.kind == "data" && d.type_label() == "aws_iam_policy_document" => {
                    if let Some(converted) = policy_doc(d) {
                        doc = converted;
                        doc_meta = Meta::of(d);
                    }
                }
                Some(_) => {}
            },
            _ => {
                if let Some(d) = attr.and_then(|a| m.referenced(a, p))
                    && d.kind == "data"
                    && d.type_label() == "aws_iam_policy_document"
                    && let Some(converted) = policy_doc(d)
                {
                    doc = converted;
                    doc_meta = Meta::of(d);
                }
            }
        }
        let policy = pm.obj([
            ("name", pm.val("")),
            ("document", doc.rego(&doc_meta)),
            ("builtin", pm.val(false)),
        ]);
        if let Some(r) = p.attr("queue_url").and_then(|a| m.referenced(a, p))
            && let Some((_, queue)) = queues.iter_mut().find(|(id, _)| *id == r.id)
        {
            match queue.get_mut("policies").and_then(J::as_array_mut) {
                Some(list) => list.push(policy),
                None => queue["policies"] = json!([policy]),
            }
            continue;
        }
        let none = Meta::none();
        queues.push((
            String::new(),
            none.obj([
                ("queueurl", none.val("")),
                (
                    "encryption",
                    none.obj([
                        ("managedencryption", none.val(false)),
                        ("kmskeyid", none.val("")),
                    ]),
                ),
                ("policies", json!([policy])),
            ]),
        ));
    }
    list(queues.into_iter().map(|(_, q)| q).collect())
}

fn redshift_sns_ssm_workspaces(m: &Modules) -> Vec<(&'static str, J)> {
    let mut clusters = Vec::new();
    let mut secrets = Vec::new();
    for module in m.0 {
        let one = Modules(std::slice::from_ref(module));
        for b in one.resources("aws_redshift_cluster") {
            let meta = Meta::of(b);
            let logging = match b.block("logging") {
                Some(l) => boolean(l, "enable", false),
                None => meta.val(false),
            };
            let snapshot = match b.block("snapshot_copy") {
                Some(s) => int(s, "retention_period", 7),
                None => meta.val(0),
            };
            let mut key = string(b, "kms_key_id", "");
            if b.attr("kms_key_id")
                .is_some_and(|a| is_reference_to(a, "aws_kms_key"))
            {
                key = kms_name(module, b, b.attr("kms_key_id"), key);
            }
            clusters.push(meta.obj([
                ("clusteridentifier", string(b, "cluster_identifier", "")),
                ("nodetype", string(b, "node_type", "")),
                ("vpcid", meta.val("")),
                ("numberofnodes", int(b, "number_of_nodes", 1)),
                (
                    "publiclyaccessible",
                    boolean(b, "publicly_accessible", true),
                ),
                (
                    "allowversionupgrade",
                    boolean(b, "allow_version_upgrade", true),
                ),
                ("masterusername", string(b, "master_username", "")),
                ("automatedsnapshotretentionperiod", snapshot),
                ("loggingenabled", logging),
                ("endpoint", meta.obj([("port", int(b, "port", 5439))])),
                (
                    "encryption",
                    meta.obj([
                        ("enabled", boolean(b, "encrypted", false)),
                        ("kmskeyid", key),
                    ]),
                ),
                (
                    "subnetgroupname",
                    string(b, "cluster_subnet_group_name", ""),
                ),
            ]));
        }
        for b in one.resources("aws_secretsmanager_secret") {
            let mut key = string(b, "kms_key_id", "alias/aws/secretsmanager");
            if b.attr("kms_key_id")
                .is_some_and(|a| is_reference_to(a, "aws_kms_key"))
            {
                key = kms_name(module, b, b.attr("kms_key_id"), key);
            }
            secrets.push(Meta::of(b).obj([("kmskeyid", key)]));
        }
    }
    let sgs: Vec<J> = m
        .resources("aws_redshift_security_group")
        .map(|b| {
            Meta::of(b).obj([(
                "description",
                string(b, "description", "Managed by Terraform"),
            )])
        })
        .collect();
    let topics: Vec<J> = m
        .resources("aws_sns_topic")
        .map(|b| {
            let meta = Meta::of(b);
            meta.obj([
                ("arn", meta.val("")),
                (
                    "encryption",
                    meta.obj([("kmskeyid", string(b, "kms_master_key_id", ""))]),
                ),
            ])
        })
        .collect();
    let workspaces: Vec<J> = m
        .resources("aws_workspaces_workspace")
        .map(|b| {
            let meta = Meta::of(b);
            let volume = |name| match b.attr(name) {
                Some(a) => {
                    let am = Meta::attr(b, a);
                    am.obj([("encryption", am.obj([("enabled", boolean(b, name, false))]))])
                }
                None => meta.obj([("encryption", meta.obj([("enabled", meta.val(false))]))]),
            };
            meta.obj([
                ("rootvolume", volume("root_volume_encryption_enabled")),
                ("uservolume", volume("user_volume_encryption_enabled")),
            ])
        })
        .collect();
    vec![
        (
            "redshift",
            json!({"clusters": list(clusters), "securitygroups": list(sgs)}),
        ),
        ("s3", json!({"buckets": s3(m)})),
        ("sns", json!({"topics": list(topics)})),
        ("sqs", json!({"queues": sqs(m)})),
        ("ssm", json!({"secrets": list(secrets)})),
        ("workspaces", json!({"workspaces": list(workspaces)})),
    ]
}
