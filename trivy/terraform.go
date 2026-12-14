package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing/fstest"

	adapter "github.com/aquasecurity/trivy/pkg/iac/adapters/terraform"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/terraform/parser"
	"github.com/aquasecurity/trivy/pkg/iac/terraform"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/owenrumney/squealer/pkg/squealer"
	"github.com/zclconf/go-cty/cty"
)

func supported(kind string) bool {
	switch kind {
	case "aws_athena_database",
		"aws_athena_workgroup",
		"aws_cloudtrail",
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
		"aws_ecs_cluster",
		"aws_efs_file_system",
		"aws_eks_cluster",
		"aws_elasticache_cluster",
		"aws_elasticache_replication_group",
		"aws_elasticache_security_group",
		"aws_flow_log",
		"aws_iam_account_password_policy",
		"aws_instance",
		"aws_kinesis_stream",
		"aws_kms_key",
		"aws_lambda_function",
		"aws_lambda_permission",
		"aws_launch_configuration",
		"aws_lb",
		"aws_mq_broker",
		"aws_msk_cluster",
		"aws_neptune_cluster",
		"aws_network_acl",
		"aws_network_acl_rule",
		"aws_opensearch_domain",
		"aws_rds_cluster",
		"aws_redshift_cluster",
		"aws_redshift_security_group",
		"aws_s3_bucket",
		"aws_s3_bucket_acl",
		"aws_s3_bucket_logging",
		"aws_s3_bucket_public_access_block",
		"aws_s3_bucket_server_side_encryption_configuration",
		"aws_s3_bucket_versioning",
		"aws_secretsmanager_secret",
		"aws_security_group",
		"aws_sns_topic",
		"aws_sqs_queue",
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
		"azurerm_mssql_firewall_rule",
		"azurerm_mssql_server",
		"azurerm_mssql_server_extended_auditing_policy",
		"azurerm_mssql_server_security_alert_policy",
		"azurerm_mysql_server",
		"azurerm_network_interface",
		"azurerm_network_security_group",
		"azurerm_network_watcher_flow_log",
		"azurerm_postgresql_configuration",
		"azurerm_postgresql_server",
		"azurerm_role_definition",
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
		"google_storage_bucket",
		"google_storage_bucket_iam_member",
		"kubernetes_network_policy",
		"nifcloud_db_instance",
		"nifcloud_db_security_group",
		"nifcloud_dns_record",
		"nifcloud_instance",
		"nifcloud_nas_instance",
		"nifcloud_nas_security_group",
		"nifcloud_router",
		"nifcloud_security_group",
		"nifcloud_security_group_rule",
		"nifcloud_vpn_gateway",
		"opc_compute_ip_address_reservation",
		"openstack_compute_instance_v2",
		"openstack_fw_rule_v1",
		"openstack_networking_secgroup_rule_v2",
		"openstack_networking_secgroup_v2":
		return true
	}
	return false
}

func staticBody(body *hclsyntax.Body, depth int) bool {
	if depth > 12 {
		return false
	}
	for _, block := range body.Blocks {
		if block.Type == "dynamic" || block.Type == "provisioner" || !staticBody(block.Body, depth+1) {
			return false
		}
	}
	for name, attr := range body.Attributes {
		if name == "policy" || name == "count" || name == "for_each" {
			return false
		}
		if name == "network_interface_ids" && depth == 1 {
			if list, ok := attr.Expr.(*hclsyntax.TupleConsExpr); ok && len(list.Exprs) == 1 {
				if _, ref := list.Exprs[0].(*hclsyntax.ScopeTraversalExpr); ref {
					continue
				}
			}
		}
		switch expr := attr.Expr.(type) {
		case *hclsyntax.ScopeTraversalExpr:
			if depth == 0 || len(expr.Traversal) > 3 {
				return false
			}
		default:
			if !literal(attr.Expr, 0) {
				return false
			}
		}
	}
	return true
}

func literal(expr hclsyntax.Expression, depth int) bool {
	if depth > 8 {
		return false
	}
	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return !e.Val.IsNull()
	case *hclsyntax.TemplateExpr:
		return e.IsStringLiteral()
	case *hclsyntax.TupleConsExpr:
		for _, v := range e.Exprs {
			if !literal(v, depth+1) {
				return false
			}
		}
	case *hclsyntax.ObjectConsExpr:
		for _, item := range e.Items {
			key, ok := item.KeyExpr.(*hclsyntax.ObjectConsKeyExpr)
			if !ok || (hcl.ExprAsKeyword(key.Wrapped) == "" && !literal(key.Wrapped, depth+1)) || !literal(item.ValueExpr, depth+1) {
				return false
			}
		}
	default:
		return false
	}
	return true
}

func resolved(b *terraform.Block) bool {
	for _, a := range b.Attributes() {
		if value := a.Value(); value == cty.NilVal || value.IsNull() || !value.IsWhollyKnown() {
			return false
		}
	}
	for _, child := range b.AllBlocks() {
		if !resolved(child) {
			return false
		}
	}
	return true
}

// The outermost metadata supplies the fingerprint, the innermost the line.
// Discard filesystem keys and repeated parent chains before crossing the pipe.
func compact(data any, budget *int) bool {
	*budget--
	if *budget < 0 {
		return false
	}
	switch v := data.(type) {
	case []any:
		for _, item := range v {
			if !compact(item, budget) {
				return false
			}
		}
	case map[string]any:
		if _, ok := v["fskey"].(string); ok && v["startline"] != nil {
			root := v
			for root["parent"] != nil {
				parent, ok := root["parent"].(map[string]any)
				if !ok {
					return false
				}
				root = parent
			}
			v["resource"] = root["resource"]
			for _, key := range []string{"parent", "fskey", "endline", "sourceprefix", "explicit"} {
				delete(v, key)
			}
			return true
		}
		for key, item := range v {
			if key == "userdata" || key == "customdata" {
				field, ok := item.(map[string]any)
				if !ok {
					return false
				}
				text, ok := field["value"].(string)
				if !ok || len(text) > 65536 {
					return false
				}
				field["value"] = text != "" && squealer.NewStringScanner().Scan(text).TransgressionFound
			}
			if key == "plaintextvalue" || key == "adminpassword" || key == "rawkey" {
				if field, ok := item.(map[string]any); ok && field["value"] != "" {
					field["value"] = "present"
				}
			}
			if !compact(item, budget) {
				return false
			}
		}
	}
	return true
}

// Trivy formats the filesystem twice per metadata node to derive a lookup key.
// This parser has one in-memory filesystem and no external module resolvers.
type moduleFS struct{ fstest.MapFS }

func (moduleFS) String() string   { return "module" }
func (moduleFS) GoString() string { return "module" }

func terraformState(files fstest.MapFS, budget *int) []any {
	dirs := map[string]bool{}
	seen := map[string]bool{}
	for path, src := range files {
		dir := filepath.Dir(path)
		dirs[dir] = true
		file, diags := hclsyntax.ParseConfig(src.Data, path, hcl.InitialPos)
		if diags.HasErrors() {
			return nil
		}
		body := file.Body.(*hclsyntax.Body)
		if len(body.Attributes) != 0 {
			return nil
		}
		for _, b := range body.Blocks {
			depth, copies := 0, 1
			switch b.Type {
			case "resource":
				if len(b.Labels) != 2 || !supported(b.Labels[0]) || !hclsyntax.ValidIdentifier(b.Labels[1]) {
					return nil
				}
				if b.Labels[0] == "google_storage_bucket" && b.Body.Attributes["versioning"] != nil {
					return nil
				}
				depth = 1
				for _, name := range []string{"count", "for_each"} {
					attr := b.Body.Attributes[name]
					if attr == nil {
						continue
					}
					if !literal(attr.Expr, 0) || (b.Body.Attributes["count"] != nil && b.Body.Attributes["for_each"] != nil) {
						return nil
					}
					v, diag := attr.Expr.Value(nil)
					if diag.HasErrors() {
						return nil
					}
					if name == "count" && v.Type() == cty.Number && v.AsBigFloat().IsInt() {
						n, _ := v.AsBigFloat().Int64()
						copies = int(n)
					} else if name == "for_each" && v.Type().IsObjectType() {
						copies = v.LengthInt()
					} else {
						return nil
					}
					if copies < 0 || copies > 64 || len(src.Data)*copies > 1<<20 {
						return nil
					}
					delete(b.Body.Attributes, name)
				}
			case "terraform":
				if len(b.Labels) != 0 {
					return nil
				}
				for _, nested := range b.Body.Blocks {
					if nested.Type != "required_providers" {
						return nil
					}
				}
			case "variable":
				if t := b.Body.Attributes["type"]; t != nil {
					switch hcl.ExprAsKeyword(t.Expr) {
					case "string", "number", "bool":
						delete(b.Body.Attributes, "type")
					default:
						return nil
					}
				}
				if len(b.Labels) != 1 || b.Body.Attributes["default"] == nil || len(b.Body.Blocks) > 0 {
					return nil
				}
			case "locals":
				if len(b.Labels) != 0 || len(b.Body.Blocks) > 0 {
					return nil
				}
			case "provider":
				if len(b.Labels) != 1 || b.Labels[0] != "aws" || len(b.Body.Blocks) != 0 {
					return nil
				}
				for name := range b.Body.Attributes {
					if name != "region" {
						return nil
					}
				}
			default:
				return nil
			}
			*budget -= max(1, copies)
			key := dir + "/" + b.Type + "." + strings.Join(b.Labels, ".")
			if *budget < 0 || seen[key] || !staticBody(b.Body, depth) {
				return nil
			}
			seen[key] = true
		}
	}
	if len(dirs) > 128 {
		return nil
	}
	ctx := context.Background()
	var states []any
	remaining := 250000
	for dir := range dirs {
		p := parser.New(moduleFS{files}, "", parser.OptionWithDownloads(false), parser.OptionStopOnHCLError(true))
		if p.ParseFS(ctx, dir) != nil {
			return nil
		}
		modules, err := p.EvaluateAll(ctx)
		if err != nil || len(modules) != 1 || len(modules[0].Ignores()) != 0 {
			return nil
		}
		for _, b := range modules.GetBlocks() {
			if b.Type() == "resource" && !resolved(b) {
				return nil
			}
		}
		state := adapter.Adapt(modules).ToRego()
		if !compact(state, &remaining) {
			return nil
		}
		states = append(states, state)
	}
	return states
}
