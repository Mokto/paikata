//! Which Terraform configurations Rust evaluates: a port of the native gate the Go decoder
//! applied before Trivy's evaluator. Every rejection leaves the configuration to Trivy.

use super::eval::{self, Block, Ids, Module, Source, type_constraint};
use super::hcl::{Body, Expr};
use super::value::{Ty, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    rc::Rc,
};

pub(super) const SUPPORTED: &[&str] = &[
    "aws_alb",
    "aws_alb_listener",
    "aws_api_gateway_domain_name",
    "aws_api_gateway_method",
    "aws_api_gateway_method_settings",
    "aws_api_gateway_resource",
    "aws_api_gateway_rest_api",
    "aws_api_gateway_stage",
    "aws_apigatewayv2_api",
    "aws_apigatewayv2_domain_name",
    "aws_apigatewayv2_stage",
    "aws_athena_database",
    "aws_athena_workgroup",
    "aws_cloudfront_distribution",
    "aws_cloudtrail",
    "aws_cloudwatch_log_delivery",
    "aws_cloudwatch_log_delivery_source",
    "aws_cloudwatch_log_group",
    "aws_codebuild_project",
    "aws_config_configuration_aggregator",
    "aws_dax_cluster",
    "aws_db_instance",
    "aws_default_vpc",
    "aws_docdb_cluster",
    "aws_dynamodb_table",
    "aws_ebs_volume",
    "aws_ecr_repository",
    "aws_ecr_repository_policy",
    "aws_ecs_cluster",
    "aws_ecs_task_definition",
    "aws_efs_file_system",
    "aws_eip",
    "aws_eks_cluster",
    "aws_elasticache_cluster",
    "aws_elasticache_replication_group",
    "aws_elasticache_security_group",
    "aws_elb",
    "aws_emr_security_configuration",
    "aws_flow_log",
    "aws_iam_access_key",
    "aws_iam_account_password_policy",
    "aws_iam_group",
    "aws_iam_group_policy",
    "aws_iam_group_policy_attachment",
    "aws_iam_policy",
    "aws_iam_role",
    "aws_iam_role_policy",
    "aws_iam_role_policy_attachment",
    "aws_iam_user",
    "aws_iam_user_policy",
    "aws_iam_user_policy_attachment",
    "aws_instance",
    "aws_internet_gateway",
    "aws_kinesis_stream",
    "aws_kms_key",
    "aws_lambda_function",
    "aws_lambda_permission",
    "aws_launch_configuration",
    "aws_launch_template",
    "aws_lb",
    "aws_lb_listener",
    "aws_mq_broker",
    "aws_msk_cluster",
    "aws_neptune_cluster",
    "aws_network_acl",
    "aws_network_acl_rule",
    "aws_opensearch_domain",
    "aws_rds_cluster",
    "aws_redshift_cluster",
    "aws_redshift_security_group",
    "aws_route_table",
    "aws_route_table_association",
    "aws_s3_bucket",
    "aws_s3_bucket_acl",
    "aws_s3_bucket_logging",
    "aws_s3_bucket_public_access_block",
    "aws_s3_bucket_server_side_encryption_configuration",
    "aws_s3_bucket_versioning",
    "aws_secretsmanager_secret",
    "aws_security_group",
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "aws_vpc_security_group_egress_rule",
    "aws_sns_topic",
    "aws_sqs_queue",
    "aws_sqs_queue_policy",
    "aws_subnet",
    "aws_vpc",
    "aws_workspaces_workspace",
    "azurerm_data_factory",
    "azurerm_data_lake_store",
    "azurerm_key_vault",
    "azurerm_key_vault_key",
    "azurerm_key_vault_secret",
    "azurerm_kubernetes_cluster",
    "azurerm_linux_function_app",
    "azurerm_linux_virtual_machine",
    "azurerm_linux_web_app",
    "azurerm_managed_disk",
    "azurerm_monitor_log_profile",
    "azurerm_mssql_firewall_rule",
    "azurerm_mssql_server",
    "azurerm_mssql_server_extended_auditing_policy",
    "azurerm_mssql_server_security_alert_policy",
    "azurerm_mysql_server",
    "azurerm_network_interface",
    "azurerm_network_interface_security_group_association",
    "azurerm_network_security_rule",
    "azurerm_network_security_group",
    "azurerm_network_watcher_flow_log",
    "azurerm_postgresql_configuration",
    "azurerm_postgresql_server",
    "azurerm_resource_group",
    "azurerm_role_definition",
    "azurerm_route",
    "azurerm_route_table",
    "azurerm_subnet",
    "azurerm_subnet_network_security_group_association",
    "azurerm_subnet_route_table_association",
    "azurerm_virtual_network",
    "azurerm_security_center_contact",
    "azurerm_security_center_subscription_pricing",
    "azurerm_storage_account",
    "azurerm_storage_container",
    "azurerm_storage_queue",
    "azurerm_synapse_workspace",
    "cloudstack_instance",
    "digitalocean_droplet",
    "digitalocean_firewall",
    "digitalocean_kubernetes_cluster",
    "digitalocean_loadbalancer",
    "digitalocean_spaces_bucket",
    "github_actions_environment_secret",
    "github_branch_protection",
    "github_repository",
    "google_bigquery_dataset",
    "google_compute_disk",
    "google_compute_firewall",
    "google_compute_instance",
    "google_compute_network",
    "google_compute_project_metadata",
    "google_compute_ssl_policy",
    "google_compute_subnetwork",
    "google_container_cluster",
    "google_container_node_pool",
    "google_dns_managed_zone",
    "google_folder_iam_member",
    "google_iam_workload_identity_pool_provider",
    "google_kms_crypto_key",
    "google_kms_key_ring",
    "google_organization_iam_member",
    "google_project",
    "google_project_iam_audit_config",
    "google_project_iam_member",
    "google_sql_database_instance",
    "google_service_account",
    "google_storage_bucket",
    "google_storage_bucket_iam_member",
    "google_storage_bucket_iam_binding",
    "google_storage_bucket_object",
    "google_storage_hmac_key",
    "kubernetes_network_policy",
    "nifcloud_db_instance",
    "nifcloud_db_security_group",
    "nifcloud_dns_record",
    "nifcloud_elb",
    "nifcloud_elb_listener",
    "nifcloud_instance",
    "nifcloud_load_balancer",
    "nifcloud_load_balancer_listener",
    "nifcloud_nas_instance",
    "nifcloud_nas_security_group",
    "nifcloud_router",
    "nifcloud_security_group",
    "nifcloud_security_group_rule",
    "nifcloud_ssl_certificate",
    "nifcloud_vpn_gateway",
    "opc_compute_ip_address_reservation",
    "openstack_compute_instance_v2",
    "openstack_fw_rule_v1",
    "openstack_networking_secgroup_rule_v2",
    "openstack_networking_secgroup_v2",
    "random_id",
    "random_pet",
    "random_string",
    "random_uuid",
];

fn identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn literal(expr: &Expr, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    match expr {
        Expr::Lit(v) => !v.null(),
        Expr::Template(parts) => parts.len() == 1 && matches!(parts[0], Expr::Lit(_)),
        Expr::Tuple(items) => items.iter().all(|e| literal(e, depth + 1)),
        Expr::Object(items) => items.iter().all(|(k, forced, v)| {
            (k.keyword().is_some() && !forced || literal(k, depth + 1)) && literal(v, depth + 1)
        }),
        _ => false,
    }
}

fn expression(expr: &Expr, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    let next = |e: &Expr| expression(e, depth + 1);
    match expr {
        Expr::Scope(_, steps) => steps.len() < 5,
        Expr::Index(c, k) => next(c) && next(k),
        Expr::Paren(e) | Expr::Not(e) | Expr::Neg(e) | Expr::Wrap(e) => next(e),
        Expr::Binary(_, a, b) => next(a) && next(b),
        Expr::Cond(c, t, f) => next(c) && next(t) && next(f),
        Expr::Template(parts) => {
            parts.len() <= 16
                && parts.iter().all(|p| match p {
                    Expr::Lit(_) => true,
                    Expr::Scope(root, _) => {
                        next(p)
                            && matches!(root.as_str(), "var" | "each" | "count" | "random_string")
                    }
                    _ => false,
                })
        }
        Expr::Call(name, args, expand) => {
            matches!(
                name.as_str(),
                "lower"
                    | "upper"
                    | "trimspace"
                    | "length"
                    | "contains"
                    | "lookup"
                    | "tobool"
                    | "tonumber"
                    | "tostring"
                    | "coalesce"
                    | "merge"
                    | "zipmap"
                    | "distinct"
                    | "jsonencode"
                    | "keys"
                    | "values"
                    | "toset"
                    | "tomap"
                    | "tolist"
                    | "sort"
                    | "compact"
                    | "element"
                    | "alltrue"
                    | "anytrue"
            ) && !expand
                && args.len() <= 8
                && args.iter().all(next)
        }
        Expr::Tuple(items) => items.iter().all(next),
        Expr::Object(items) => items.iter().all(|(k, forced, v)| {
            (k.keyword().is_some() && !forced || literal(k, depth + 1)) && next(v)
        }),
        _ => literal(expr, depth),
    }
}

fn static_body(body: &Body, depth: usize) -> bool {
    depth <= 12
        && body.blocks.iter().all(|b| {
            b.kind != "dynamic" && b.kind != "provisioner" && static_body(&b.body, depth + 1)
        })
        && body.attrs.iter().all(|a| {
            !matches!(
                a.name.as_str(),
                "count" | "for_each" | "source_policy_documents" | "override_policy_documents"
            ) && (literal(&a.expr, 0) || depth > 0 && expression(&a.expr, 0))
        })
}

fn literal_string(body: &Body, name: &str) -> Option<String> {
    let a = body.attr(name)?;
    if !literal(&a.expr, 0) {
        return None;
    }
    match eval::eval(&a.expr, &eval::Ctx::root()) {
        Value::String(s) => Some(s),
        _ => None,
    }
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or(".", |(d, _)| d)
}

fn visit_calls(expr: &Expr, found: &mut bool) {
    match expr {
        Expr::Call(name, args, _) => {
            if name.starts_with("file") || name == "templatefile" {
                *found = true;
            }
            args.iter().for_each(|a| visit_calls(a, found));
        }
        Expr::Template(p) | Expr::Tuple(p) | Expr::Other(p) => {
            p.iter().for_each(|a| visit_calls(a, found))
        }
        Expr::Wrap(e) | Expr::Rel(e, _) | Expr::Not(e) | Expr::Neg(e) | Expr::Paren(e) => {
            visit_calls(e, found)
        }
        Expr::Index(a, b) | Expr::Binary(_, a, b) => {
            visit_calls(a, found);
            visit_calls(b, found);
        }
        Expr::Cond(a, b, c) => [a, b, c].iter().for_each(|e| visit_calls(e, found)),
        Expr::Object(items) => items.iter().for_each(|(k, _, v)| {
            visit_calls(k, found);
            visit_calls(v, found);
        }),
        Expr::Lit(_) | Expr::Scope(..) => {}
    }
}

fn reads_files(body: &Body) -> bool {
    let mut found = false;
    for a in &body.attrs {
        visit_calls(&a.expr, &mut found);
    }
    found || body.blocks.iter().any(|b| reads_files(&b.body))
}

/// The Go `version.NewConstraints` forms Rust can vouch for.
fn version_constraint(s: &str) -> bool {
    !s.is_empty()
        && s.split(',').all(|part| {
            let part = part.trim();
            let rest = ["~>", ">=", "<=", "!=", "=", ">", "<"]
                .iter()
                .find_map(|op| part.strip_prefix(op))
                .unwrap_or(part)
                .trim_start();
            let rest = rest.strip_prefix('v').unwrap_or(rest);
            let nums: Vec<_> = rest.split('.').collect();
            (1..=3).contains(&nums.len())
                && nums
                    .iter()
                    .all(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        })
}

fn registry_source(s: &str) -> bool {
    let word = |w: &str, lower: bool| {
        w.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
            && w.chars().all(|c| {
                if lower {
                    c.is_ascii_lowercase() || c.is_ascii_digit()
                } else {
                    c.is_ascii_alphanumeric() || c == '_' || c == '-'
                }
            })
    };
    let (addr, sub) = s.split_once("//").map_or((s, None), |(a, b)| (a, Some(b)));
    let parts: Vec<_> = addr.split('/').collect();
    parts.len() == 3
        && word(parts[0], false)
        && word(parts[1], false)
        && !parts[2].is_empty()
        && parts[2]
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && sub.is_none_or(|sub| {
            sub.split('/').all(|w| {
                !w.is_empty()
                    && w.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            })
        })
}

fn walk_scopes(expr: &Expr, f: &mut dyn FnMut(&str)) {
    let mut vars = Vec::new();
    expr.variables(&mut vars);
    for (root, _) in vars {
        f(root);
    }
}

fn isolated_registry(bodies: &BTreeMap<&str, &Body>) -> bool {
    let (mut vars, mut random, mut modules) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for body in bodies.values() {
        for b in &body.blocks {
            match b.kind.as_str() {
                "module" => {
                    let source = literal_string(&b.body, "source").unwrap_or_default();
                    let version = literal_string(&b.body, "version").unwrap_or_default();
                    if b.labels.len() != 1
                        || !registry_source(&source)
                        || !version_constraint(&version)
                    {
                        return false;
                    }
                    modules.insert(b.labels[0].as_str());
                }
                "variable" if b.labels.len() == 1 => {
                    vars.insert(b.labels[0].as_str());
                }
                "resource"
                    if b.labels.len() == 2
                        && b.labels[0] == "random_string"
                        && b.body.attr("count").is_none()
                        && b.body.attr("for_each").is_none() =>
                {
                    random.insert(b.labels[1].as_str());
                }
                _ => {}
            }
        }
    }
    if modules.is_empty() {
        return false;
    }
    fn body_refs(body: &Body, f: &mut dyn FnMut(&str)) {
        for a in &body.attrs {
            if contains_other(&a.expr) {
                f("var");
            }
            walk_scopes(&a.expr, f);
        }
        for b in &body.blocks {
            body_refs(&b.body, f);
        }
    }
    for body in bodies.values() {
        for b in &body.blocks {
            if b.kind != "module" && b.kind != "output" {
                let mut isolated = true;
                body_refs(&b.body, &mut |root| {
                    if root == "module" || root == "var" {
                        isolated = false;
                    }
                });
                if !isolated {
                    return false;
                }
                continue;
            }
            for a in &b.body.attrs {
                if a.name == "providers" || a.name == "depends_on" || contains_other(&a.expr) {
                    return false;
                }
                let mut refs = Vec::new();
                a.expr.variables(&mut refs);
                for (root, steps) in refs {
                    use super::hcl::Step;
                    let Some(Step::Attr(id)) = steps.first() else {
                        return false;
                    };
                    if root == "var" && steps.len() == 1 && vars.contains(id.as_str()) {
                        continue;
                    }
                    let Some(Step::Attr(field)) = steps.get(1).filter(|_| steps.len() == 2) else {
                        return false;
                    };
                    match root {
                        "module"
                            if b.kind == "output"
                                && a.name == "value"
                                && modules.contains(id.as_str()) => {}
                        "random_string" if field == "result" && random.contains(id.as_str()) => {}
                        _ => return false,
                    }
                }
            }
        }
    }
    true
}

fn contains_other(expr: &Expr) -> bool {
    match expr {
        Expr::Other(_) => true,
        Expr::Template(p) | Expr::Tuple(p) | Expr::Call(_, p, _) => p.iter().any(contains_other),
        Expr::Wrap(e) | Expr::Rel(e, _) | Expr::Not(e) | Expr::Neg(e) | Expr::Paren(e) => {
            contains_other(e)
        }
        Expr::Index(a, b) | Expr::Binary(_, a, b) => contains_other(a) || contains_other(b),
        Expr::Cond(a, b, c) => contains_other(a) || contains_other(b) || contains_other(c),
        Expr::Object(items) => items
            .iter()
            .any(|(k, _, v)| contains_other(k) || contains_other(v)),
        Expr::Lit(_) | Expr::Scope(..) => false,
    }
}

/// Without an evaluation context, hclsyntax fails on any variable or function call.
fn needs_context(expr: &Expr) -> bool {
    match expr {
        Expr::Scope(..) | Expr::Call(..) | Expr::Other(_) => true,
        Expr::Template(p) | Expr::Tuple(p) => p.iter().any(needs_context),
        Expr::Wrap(e) | Expr::Rel(e, _) | Expr::Not(e) | Expr::Neg(e) | Expr::Paren(e) => {
            needs_context(e)
        }
        Expr::Index(a, b) | Expr::Binary(_, a, b) => needs_context(a) || needs_context(b),
        Expr::Cond(a, b, c) => needs_context(a) || needs_context(b) || needs_context(c),
        Expr::Object(items) => items.iter().any(|(k, forced, v)| {
            (k.keyword().is_none() || *forced) && needs_context(k) || needs_context(v)
        }),
        Expr::Lit(_) => false,
    }
}

/// `expansionContext`: root defaults and locals derived directly from them.
fn expansion_context(bodies: &BTreeMap<&str, &Body>) -> Option<Rc<eval::Ctx>> {
    let dirs: BTreeSet<_> = bodies.keys().map(|p| dir_of(p)).collect();
    if dirs.len() > 1 {
        return None;
    }
    let mut needs = false;
    let (mut variables, mut locals) = (Vec::new(), Vec::new());
    for body in bodies.values() {
        for b in &body.blocks {
            match b.kind.as_str() {
                "resource" => {
                    needs |= b.body.attr("count").is_some()
                        || b.body.attr("for_each").is_some()
                        || b.body.blocks.iter().any(|c| c.kind == "dynamic");
                }
                "variable" if b.labels.len() == 1 => variables.push(b),
                "locals" => locals.push(b),
                _ => {}
            }
        }
    }
    if !needs {
        return None;
    }
    let empty = eval::Ctx::root();
    let mut vars = BTreeMap::new();
    for b in variables {
        let Some(def) = b.body.attr("default").filter(|d| literal(&d.expr, 0)) else {
            continue;
        };
        let mut v = eval::eval(&def.expr, &empty);
        if !v.known() {
            continue;
        }
        if let Some(t) = b.body.attr("type") {
            let Some(ty) = type_constraint(&t.expr).filter(|t| !t.has_dynamic()) else {
                continue;
            };
            match super::value::convert(&v, &ty) {
                Some(c) if c.known() => v = c,
                _ => continue,
            }
        }
        vars.insert(b.labels[0].clone(), v);
    }
    let ctx = eval::Ctx::root();
    ctx.set_var("var", Value::Object(vars));
    let mut values = BTreeMap::new();
    for b in locals {
        for a in &b.body.attrs {
            if !expression(&a.expr, 0) {
                continue;
            }
            let v = eval::eval(&a.expr, &ctx);
            if v.wholly_known() && !v.null() {
                values.insert(a.name.clone(), v);
            }
        }
    }
    ctx.set_var("local", Value::Object(values));
    Some(ctx)
}

fn expansion_size(
    expr: Option<&Expr>,
    count: bool,
    ctx: Option<&Rc<eval::Ctx>>,
    dynamic: bool,
) -> Option<usize> {
    let expr = expr.filter(|e| expression(e, 0) && (ctx.is_some() || !needs_context(e)))?;
    let v = eval::eval(expr, ctx.map_or(&*eval::Ctx::root(), |c| &**c));
    if v.null() || !v.wholly_known() {
        return None;
    }
    if count {
        let Value::Number(n) = v else { return None };
        return n
            .as_int()
            .filter(|n| (0..=64).contains(n))
            .map(|n| n as usize);
    }
    match v.ty() {
        Ty::Object(_) | Ty::Map(_) => v.len(),
        Ty::Set(e) if *e == Ty::String => v.len(),
        Ty::Tuple(_) | Ty::List(_) if dynamic => v.len(),
        _ => None,
    }
}

pub(super) struct Configuration {
    pub paths: Vec<String>,
    pub states: Vec<serde_json::Value>,
    #[cfg(test)]
    pub roots: Vec<Vec<Module>>,
}

struct Evaluated {
    states: Vec<serde_json::Value>,
    #[cfg(test)]
    roots: Vec<Vec<Module>>,
}

pub(super) type Fallback = BTreeMap<&'static str, usize>;

#[allow(clippy::too_many_lines)]
fn states(
    group: &BTreeMap<&str, &Body>,
    sizes: &BTreeMap<&str, usize>,
    texts: &BTreeMap<&str, &str>,
    budget: &mut i64,
    remaining: &mut i64,
    ids: &Ids,
) -> Result<Evaluated, &'static str> {
    let registry = isolated_registry(group);
    let ctx = expansion_context(group);
    let mut cost: BTreeMap<&str, i64> = BTreeMap::new();
    let mut bytes: BTreeMap<&str, i64> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut children: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut calls: BTreeMap<String, Vec<&Body>> = BTreeMap::new();
    let mut required: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (&path, &body) in group {
        if path.ends_with(".tfvars") {
            if !body.blocks.is_empty() || !static_body(body, 0) {
                return Err("variables");
            }
            continue;
        }
        let dir = dir_of(path);
        *cost.entry(dir).or_default() += 1;
        *bytes.entry(dir).or_default() += sizes[path] as i64;
        if !body.attrs.is_empty() {
            return Err("structure");
        }
        for b in &body.blocks {
            let mut depth = 0;
            let mut copies = 1usize;
            let mut checked = b.body.clone();
            match b.kind.as_str() {
                "resource" => {
                    if b.labels.len() != 2
                        || !SUPPORTED.contains(&b.labels[0].as_str())
                        || !identifier(&b.labels[1])
                    {
                        return Err("resource");
                    }
                    if b.body.attr("policy").is_some()
                        && !matches!(
                            b.labels[0].as_str(),
                            "aws_iam_policy"
                                | "aws_iam_group_policy"
                                | "aws_iam_user_policy"
                                | "aws_iam_role_policy"
                                | "aws_ecr_repository_policy"
                                | "aws_sqs_queue"
                                | "aws_sqs_queue_policy"
                        )
                    {
                        return Err("policy");
                    }
                    depth = 1;
                    let count = b.body.attr("count");
                    let each = b.body.attr("for_each");
                    if count.is_some() && each.is_some() {
                        return Err("iteration");
                    }
                    if let Some(it) = count.or(each) {
                        copies =
                            expansion_size(Some(&it.expr), count.is_some(), ctx.as_ref(), false)
                                .filter(|n| *n <= 64)
                                .ok_or("iteration")?;
                        checked.attrs.retain(|a| a.name != it.name);
                    }
                    let mut nested = 1;
                    for child in b.body.blocks.iter().filter(|c| c.kind == "dynamic") {
                        if child.labels.len() != 1
                            || !identifier(&child.labels[0])
                            || child.body.attrs.len() != 1
                            || child.body.blocks.len() != 1
                            || child.body.blocks[0].kind != "content"
                            || !static_body(&child.body.blocks[0].body, 2)
                        {
                            return Err("iteration");
                        }
                        let n = expansion_size(
                            child.body.attr("for_each").map(|a| &a.expr),
                            false,
                            ctx.as_ref(),
                            true,
                        )
                        .filter(|n| (1..=64).contains(n))
                        .ok_or("iteration")?;
                        nested += n;
                    }
                    copies *= nested;
                    if copies > 64 || sizes[path] * copies > 1 << 20 {
                        return Err("limit");
                    }
                    checked.blocks.retain(|c| c.kind != "dynamic");
                }
                "data" => {
                    if b.labels.len() != 2 || !identifier(&b.labels[1]) {
                        return Err("data");
                    }
                    match b.labels[0].as_str() {
                        "aws_ami" | "aws_iam_policy_document" => {}
                        "aws_caller_identity"
                        | "aws_region"
                        | "aws_partition"
                        | "aws_availability_zones"
                        | "google_storage_project_service_account"
                        | "azurerm_client_config" => {
                            if !b.body.blocks.is_empty() {
                                return Err("data");
                            }
                        }
                        _ => return Err("data"),
                    }
                    depth = 1;
                }
                "module" => {
                    let name = literal_string(&b.body, "source").unwrap_or_default();
                    if b.labels.len() != 1 || !identifier(&b.labels[0]) || !b.body.blocks.is_empty()
                    {
                        return Err("module_source");
                    }
                    depth = 1;
                    if !registry {
                        if !name.starts_with("./") && !name.starts_with("../") {
                            return Err("module_source");
                        }
                        let child = eval::join(dir, &name)
                            .filter(|c| c != "." && !c.starts_with(".."))
                            .ok_or("module_source")?;
                        children.entry(dir).or_default().push(child.clone());
                        calls.entry(child).or_default().push(&b.body);
                    }
                }
                "output" => {
                    if b.labels.len() != 1
                        || !identifier(&b.labels[0])
                        || b.body.attr("value").is_none()
                        || !b.body.blocks.is_empty()
                    {
                        return Err("output");
                    }
                    depth = 1;
                }
                "terraform" => {
                    if !b.labels.is_empty() {
                        return Err("structure");
                    }
                    if b.body
                        .blocks
                        .iter()
                        .any(|n| n.kind != "required_providers" && n.kind != "cloud")
                    {
                        return Err("terraform_block");
                    }
                }
                "variable" => {
                    if let Some(t) = b.body.attr("type") {
                        let ty = type_constraint(&t.expr).ok_or("variable_type")?;
                        if ty.has_dynamic() && ty != Ty::Map(Box::new(Ty::Dynamic)) {
                            return Err("variable_type");
                        }
                        checked.attrs.retain(|a| a.name != "type");
                    }
                    if b.labels.len() != 1 || !identifier(&b.labels[0]) || !b.body.blocks.is_empty()
                    {
                        return Err("variables");
                    }
                    if b.body.attr("default").is_none() {
                        required.entry(dir).or_default().push(&b.labels[0]);
                    }
                }
                "locals" => {
                    for a in &b.body.attrs {
                        if !seen.insert(format!("{dir}/locals.{}", a.name)) {
                            return Err("duplicate");
                        }
                    }
                    depth = 1;
                    if !b.labels.is_empty() || !b.body.blocks.is_empty() {
                        return Err("structure");
                    }
                }
                "provider" => {
                    depth = 1;
                    if b.labels.len() != 1 {
                        return Err("provider");
                    }
                    let attrs = |allowed: &[&str]| {
                        b.body
                            .attrs
                            .iter()
                            .all(|a| allowed.contains(&a.name.as_str()))
                    };
                    let ok = match b.labels[0].as_str() {
                        "aws" => {
                            b.body.blocks.len() <= 1
                                && b.body.blocks.iter().all(|n| n.kind == "default_tags")
                                && attrs(&["region"])
                        }
                        "google" => {
                            b.body.blocks.is_empty() && attrs(&["region", "project", "zone"])
                        }
                        "random" => b.body.attrs.is_empty() && b.body.blocks.is_empty(),
                        "azurerm" => {
                            b.body.attrs.is_empty()
                                && b.body.blocks.len() == 1
                                && b.body.blocks[0].kind == "features"
                        }
                        _ => false,
                    };
                    if !ok {
                        return Err("provider");
                    }
                }
                _ => return Err("structure"),
            }
            *cost.get_mut(dir).unwrap() += copies.max(1) as i64;
            let key = format!("{dir}/{}.{}", b.kind, b.labels.join("."));
            if seen.contains(&key) || !static_body(&checked, depth) {
                return Err("expression");
            }
            if b.kind != "locals" {
                seen.insert(key);
            }
        }
    }
    for (dir, names) in &required {
        let callers = calls.get(*dir).map_or(&[][..], Vec::as_slice);
        if callers.is_empty() && !registry {
            return Err("missing_input");
        }
        if callers
            .iter()
            .any(|call| names.iter().any(|n| call.attr(n).is_none()))
        {
            return Err("missing_input");
        }
    }
    struct Walk<'a, 'b> {
        cost: &'a BTreeMap<&'b str, i64>,
        bytes: &'a BTreeMap<&'b str, i64>,
        children: &'a BTreeMap<&'b str, Vec<String>>,
        budget: &'a mut i64,
        bytes_left: i64,
        visited: BTreeSet<String>,
    }
    impl Walk<'_, '_> {
        // Charge the entire call graph before evaluation clones a shared subtree.
        fn visit(
            &mut self,
            path: &str,
            depth: usize,
            instances: &mut BTreeMap<String, i64>,
        ) -> bool {
            let c = self.cost.get(path).copied().unwrap_or(0);
            *self.budget -= c;
            self.bytes_left -= self.bytes.get(path).copied().unwrap_or(0);
            if depth > 4 || c == 0 || *self.budget < 0 || self.bytes_left < 0 {
                return false;
            }
            *instances.entry(path.to_string()).or_default() += 1;
            self.visited.insert(path.to_string());
            let children = self.children.get(path).cloned().unwrap_or_default();
            children.iter().all(|k| self.visit(k, depth + 1, instances))
        }
    }
    let mut roots: BTreeMap<&str, BTreeMap<String, i64>> = BTreeMap::new();
    let mut walk = Walk {
        cost: &cost,
        bytes: &bytes,
        children: &children,
        budget,
        bytes_left: 8 << 20,
        visited: BTreeSet::new(),
    };
    for &dir in cost.keys() {
        if calls.contains_key(dir) {
            continue;
        }
        let mut instances = BTreeMap::new();
        if !walk.visit(dir, 0, &mut instances) {
            return Err("module_graph");
        }
        roots.insert(dir, instances);
    }
    let visited = walk.visited;
    if visited.len() != cost.len() || roots.is_empty() {
        return Err("module_graph");
    }
    let files: BTreeMap<String, Rc<Body>> = group
        .iter()
        .filter(|(p, _)| !p.ends_with(".tfvars"))
        .map(|(p, b)| (p.to_string(), Rc::new((*b).clone())))
        .collect();
    let src = Source { files: &files, ids };
    let mut out = Evaluated {
        states: Vec::new(),
        #[cfg(test)]
        roots: Vec::new(),
    };
    for (root, mut instances) in roots {
        let modules = eval::evaluate(&src, root).ok_or("parser")?;
        for m in &modules {
            let ignored = texts.iter().any(|(p, t)| {
                dir_of(p) == m.path && (t.contains("trivy:") || t.contains("tfsec:"))
            });
            if ignored {
                return Err("ignore");
            }
            *instances.entry(m.path.clone()).or_default() -= 1;
            for b in &m.blocks {
                if registry && (b.kind == "module" || b.kind == "output") {
                    continue;
                }
                if matches!(
                    b.kind.as_str(),
                    "resource" | "module" | "locals" | "output" | "provider" | "data"
                ) && !resolved(b, Some(m))
                {
                    return Err("unresolved");
                }
            }
        }
        if instances.values().any(|n| *n != 0) {
            return Err("module_graph");
        }
        out.states.push(super::adapt::state(&modules, remaining)?);
        #[cfg(test)]
        out.roots.push(modules);
    }
    Ok(out)
}

fn terminal_output(module: &Module, b: &Block, expr: &Expr) -> bool {
    use super::hcl::Step;
    let Expr::Scope(root, steps) = expr else {
        return false;
    };
    let (Some(Step::Attr(name)), Some(Step::Attr(field))) = (steps.first(), steps.get(1)) else {
        return false;
    };
    let _ = b;
    !module.has_parent
        && steps.len() == 2
        && module.blocks.iter().any(|r| {
            r.kind == "resource"
                && r.type_label() == root
                && r.name_label() == name
                && !r.expanded
                && r.attr(field).is_none()
        })
}

fn resolved(b: &Block, module: Option<&Module>) -> bool {
    b.attrs.iter().all(|a| {
        let v = b.value(a);
        (v.wholly_known() && !v.null())
            || module.is_some_and(|m| {
                b.kind == "output" && a.name == "value" && terminal_output(m, b, &a.expr)
            })
    }) && b
        .children
        .iter()
        .all(|c| (c.kind == "dynamic" && c.expanded) || resolved(c, None))
}

/// `configurations`: split the reviewed files into independent configurations, evaluate
/// each one Rust can prove and count the files left to Trivy by first reason.
pub(super) fn configurations(
    files: &BTreeMap<String, (Body, String)>,
    budget: &mut i64,
    fallback: &mut Fallback,
    ids: &Ids,
) -> Vec<Configuration> {
    let reject = |fallback: &mut Fallback, reason| {
        fallback.clear();
        fallback.insert(reason, files.len());
        Vec::new()
    };
    if std::env::vars_os().any(|(k, _)| k.as_encoded_bytes().starts_with(b"TF_VAR_")) {
        return reject(fallback, "environment");
    }
    let mut paths: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut links: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (path, (body, _)) in files {
        let dir = dir_of(path);
        paths.entry(dir).or_default().push(path);
        if paths.len() > 128 {
            return reject(fallback, "limit");
        }
        for b in body.blocks.iter().filter(|b| b.kind == "module") {
            let Some(name) = literal_string(&b.body, "source").filter(|s| !s.is_empty()) else {
                return reject(fallback, "module_source");
            };
            if !name.starts_with('.') {
                continue;
            }
            let Some(child) = eval::join(dir, &name) else {
                return reject(fallback, "missing_module");
            };
            links
                .entry(dir.to_string())
                .or_default()
                .push(child.clone());
            links.entry(child).or_default().push(dir.to_string());
        }
    }
    if links.keys().any(|d| !paths.contains_key(d.as_str())) {
        return reject(fallback, "missing_module");
    }
    if paths.len() > 1 && files.values().any(|(b, _)| reads_files(b)) {
        return reject(fallback, "file_access");
    }
    let mut configs = Vec::new();
    let mut done = BTreeSet::new();
    let mut remaining: i64 = 250_000;
    for &start in paths.keys() {
        if done.contains(start) {
            continue;
        }
        let mut group: BTreeMap<&str, &Body> = BTreeMap::new();
        let mut sizes = BTreeMap::new();
        let mut texts = BTreeMap::new();
        let mut queue = VecDeque::from([start.to_string()]);
        while let Some(dir) = queue.pop_front() {
            let Some(ps) = paths.get(dir.as_str()) else {
                continue;
            };
            if !done.insert(dir.clone()) {
                continue;
            }
            for &p in ps {
                let (body, text) = &files[p];
                group.insert(p, body);
                sizes.insert(p, text.len());
                texts.insert(p, text.as_str());
            }
            queue.extend(links.get(&dir).into_iter().flatten().cloned());
        }
        match states(&group, &sizes, &texts, budget, &mut remaining, ids) {
            _ if *budget < 0 || remaining < 0 => return reject(fallback, "limit"),
            Ok(e) => configs.push(Configuration {
                paths: group.keys().map(|p| p.to_string()).collect(),
                states: e.states,
                #[cfg(test)]
                roots: e.roots,
            }),
            Err(reason) => *fallback.entry(reason).or_default() += group.len(),
        }
    }
    configs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `gate_matches_go` for many roots: `PAIKATA_TF_MANY` lists `[dir, paths, dump, state]`.
    #[test]
    #[ignore]
    fn gate_matches_go_many() {
        let many: Vec<[String; 4]> = serde_json::from_slice(
            &std::fs::read(std::env::var("PAIKATA_TF_MANY").unwrap()).unwrap(),
        )
        .unwrap();
        for [dir, paths, dump, state] in many {
            let result =
                std::panic::catch_unwind(|| compare(&dir, &paths, &dump, Some(&state), None));
            if result.is_err() {
                println!("PANIC {dir}");
            }
        }
    }

    /// Compare accepted configurations and evaluated roots with a Go `tfdump` file.
    #[test]
    #[ignore]
    fn gate_matches_go() {
        let var = |k| std::env::var(k).unwrap();
        compare(
            &var("PAIKATA_TF_DIR"),
            &var("PAIKATA_TF_PATHS"),
            &var("PAIKATA_TF_DUMP"),
            std::env::var("PAIKATA_TF_STATE").ok().as_deref(),
            std::env::var("PAIKATA_TF_OUT").ok().as_deref(),
        );
    }

    fn compare(
        dir: &str,
        paths: &str,
        dump: &str,
        state_out: Option<&str>,
        eval_out: Option<&str>,
    ) {
        let dir = std::path::PathBuf::from(dir);
        let paths: Vec<String> = serde_json::from_slice(&std::fs::read(paths).unwrap()).unwrap();
        let go: serde_json::Value = serde_json::from_slice(&std::fs::read(dump).unwrap()).unwrap();
        let mut files = BTreeMap::new();
        let mut reviewed = true;
        for p in &paths {
            let text = std::fs::read_to_string(dir.join(p)).unwrap_or_default();
            match super::super::hcl::review(&text) {
                Some(body) => {
                    files.insert(p.clone(), (body, text));
                }
                None => reviewed = false,
            }
        }
        let ids = Ids::new();
        let mut fallback = Fallback::new();
        let mut budget = 8192;
        let configs = if reviewed {
            configurations(&files, &mut budget, &mut fallback, &ids)
        } else {
            Vec::new()
        };
        let go_paths: BTreeSet<Vec<String>> = go["terraform"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| serde_json::from_value(c["paths"].clone()).unwrap())
            .collect();
        let rust_paths: BTreeSet<Vec<String>> = configs.iter().map(|c| c.paths.clone()).collect();
        println!("reviewed go={} rust={reviewed}", go["reviewed"]);
        println!(
            "go fallback {}  rust fallback {:?}",
            go["fallback"], fallback
        );
        println!(
            "accepted go={} rust={} both={}",
            go_paths.len(),
            rust_paths.len(),
            go_paths.intersection(&rust_paths).count()
        );
        for p in rust_paths.difference(&go_paths) {
            println!("RUST-ONLY {p:?}");
        }
        for p in go_paths.difference(&rust_paths) {
            println!("GO-ONLY {:?}", &p[..p.len().min(4)]);
        }
        if let Some(out) = state_out {
            let states: Vec<_> = configs
                .iter()
                .map(|c| serde_json::json!({"paths": c.paths, "states": c.states}))
                .collect();
            std::fs::write(out, serde_json::to_vec(&states).unwrap()).unwrap();
        }
        if let Some(out) = eval_out {
            let mut roots = Vec::new();
            for c in &configs {
                for modules in &c.roots {
                    let ms: Vec<_> = modules
                        .iter()
                        .map(|m| serde_json::json!({"path": m.path, "blocks": m.blocks.iter().map(super::super::eval::tests::block_json).collect::<Vec<_>>()}))
                        .collect();
                    roots.push(serde_json::json!({"root": modules[0].path, "modules": ms}));
                }
            }
            let go_roots: Vec<_> = go["roots"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| roots.iter().any(|x| x["root"] == r["root"]))
                .cloned()
                .collect();
            roots.sort_by_key(|r| r["root"].as_str().unwrap().to_string());
            let mut go_roots = go_roots;
            go_roots.sort_by_key(|r| r["root"].as_str().unwrap().to_string());
            std::fs::write(
                out,
                serde_json::to_vec(&serde_json::json!({"parse_failed": [], "roots": roots}))
                    .unwrap(),
            )
            .unwrap();
            std::fs::write(
                format!("{out}.go"),
                serde_json::to_vec(&serde_json::json!({"roots": go_roots})).unwrap(),
            )
            .unwrap();
        }
    }
}
