package main

import (
	"context"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing/fstest"

	adapter "github.com/aquasecurity/trivy/pkg/iac/adapters/terraform"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/terraform/parser"
	"github.com/aquasecurity/trivy/pkg/iac/terraform"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/owenrumney/squealer/pkg/squealer"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
)

func supported(kind string) bool {
	switch kind {
	case "aws_alb",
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
		"azurerm_subnet",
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
		"google_storage_bucket",
		"google_storage_bucket_iam_member",
		"google_storage_bucket_iam_binding",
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
		"random_pet":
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
		if name == "count" || name == "for_each" || name == "source_policy_documents" || name == "override_policy_documents" {
			return false
		}
		if !literal(attr.Expr, 0) && (depth == 0 || !expression(attr.Expr, 0)) {
			return false
		}
	}
	return true
}

func expression(expr hclsyntax.Expression, depth int) bool {
	if depth > 8 {
		return false
	}
	next := func(e hclsyntax.Expression) bool { return expression(e, depth+1) }
	switch e := expr.(type) {
	case *hclsyntax.ScopeTraversalExpr:
		return len(e.Traversal) <= 5
	case *hclsyntax.ParenthesesExpr:
		return next(e.Expression)
	case *hclsyntax.UnaryOpExpr:
		return next(e.Val)
	case *hclsyntax.BinaryOpExpr:
		return next(e.LHS) && next(e.RHS)
	case *hclsyntax.ConditionalExpr:
		return next(e.Condition) && next(e.TrueResult) && next(e.FalseResult)
	case *hclsyntax.TemplateWrapExpr:
		return next(e.Wrapped)
	case *hclsyntax.TemplateExpr:
		if len(e.Parts) > 16 {
			return false
		}
		for _, part := range e.Parts {
			switch p := part.(type) {
			case *hclsyntax.LiteralValueExpr:
			case *hclsyntax.ScopeTraversalExpr:
				if p.Traversal.RootName() != "var" && p.Traversal.RootName() != "each" && p.Traversal.RootName() != "count" {
					return false
				}
			default:
				return false
			}
		}
	case *hclsyntax.FunctionCallExpr:
		switch e.Name {
		case "lower", "upper", "trimspace", "length", "contains", "lookup", "tobool", "tonumber", "tostring", "coalesce",
			"jsonencode", "keys", "values", "toset", "tomap", "tolist", "sort", "compact", "element", "alltrue", "anytrue":
		default:
			return false
		}
		if e.ExpandFinal || len(e.Args) > 8 {
			return false
		}
		for _, arg := range e.Args {
			if !next(arg) {
				return false
			}
		}
	case *hclsyntax.TupleConsExpr:
		for _, v := range e.Exprs {
			if literal(v, depth+1) {
				continue
			}
			ref, ok := v.(*hclsyntax.ScopeTraversalExpr)
			if !ok || len(ref.Traversal) > 5 || ref.Traversal.RootName() == "local" {
				return false
			}
		}
	default:
		return literal(expr, depth)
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
		// Trivy retains the iterator template alongside the expanded children.
		if child.Type() == "dynamic" && child.IsExpanded() {
			continue
		}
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
			if key == "userdata" || key == "customdata" || (key == "value" && v["name"] != nil && v["__defsec_metadata"] == nil) {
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

func terraformInput(path string) bool {
	switch filepath.Ext(path) {
	case ".tf", ".tofu", ".tfvars":
		return true
	}
	return false
}

// Only attest a complete syntax and structural review. On any issue the
// normal manifest pass must still produce its diagnostics and suppressions.
func reviewTerraform(files fstest.MapFS) map[string]*hclsyntax.Body {
	bodies := make(map[string]*hclsyntax.Body, len(files))
	for path, src := range files {
		file, diags := hclsyntax.ParseConfig(src.Data, path, hcl.InitialPos)
		if diags.HasErrors() {
			return nil
		}
		body := file.Body.(*hclsyntax.Body)
		for _, b := range body.Blocks {
			if invalidVersioning(b) {
				return nil
			}
		}
		bodies[path] = body
	}
	return bodies
}

type configuration struct {
	Paths []string `json:"paths"`
	State any      `json:"state"`
}

func moduleSource(b *hclsyntax.Block) string {
	source := b.Body.Attributes["source"]
	if source == nil || !literal(source.Expr, 0) {
		return ""
	}
	v, diags := source.Expr.Value(nil)
	if diags.HasErrors() || v.Type() != cty.String {
		return ""
	}
	return v.AsString()
}

// Trivy discovers roots across all directories. Keep both ends of every
// local call together, including multiple callers of the same child.
func configurations(files fstest.MapFS, bodies map[string]*hclsyntax.Body, budget *int) []configuration {
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "TF_VAR_") {
			return nil
		}
	}
	paths := map[string][]string{}
	links := map[string][]string{}
	for path, body := range bodies {
		dir := filepath.Dir(path)
		paths[dir] = append(paths[dir], path)
		if len(paths) > 128 {
			return nil
		}
		for _, b := range body.Blocks {
			if b.Type != "module" {
				continue
			}
			name := moduleSource(b)
			if name == "" {
				return nil
			}
			if !strings.HasPrefix(name, ".") {
				continue
			}
			child := filepath.Join(dir, name)
			links[dir] = append(links[dir], child)
			links[child] = append(links[child], dir)
		}
	}
	for dir := range links {
		// The pinned resolver retries missing relative paths from the scan root.
		if paths[dir] == nil {
			return nil
		}
	}
	if len(paths) > 1 {
		for _, body := range bodies {
			readsFiles := false
			hclsyntax.VisitAll(body, func(node hclsyntax.Node) hcl.Diagnostics {
				if call, ok := node.(*hclsyntax.FunctionCallExpr); ok && (strings.HasPrefix(call.Name, "file") || call.Name == "templatefile") {
					readsFiles = true
				}
				return nil
			})
			if readsFiles {
				return nil
			}
		}
	}
	var configs []configuration
	remaining := 250000
	for _, start := range slices.Sorted(maps.Keys(paths)) {
		if paths[start] == nil {
			continue
		}
		group := fstest.MapFS{}
		blocks := map[string]*hclsyntax.Body{}
		queue := []string{start}
		for len(queue) > 0 {
			dir := queue[0]
			queue = queue[1:]
			if paths[dir] == nil {
				continue
			}
			for _, path := range paths[dir] {
				group[path] = files[path]
				blocks[path] = bodies[path]
			}
			delete(paths, dir)
			queue = append(queue, links[dir]...)
		}
		if state := terraformState(group, blocks, budget, &remaining); state != nil {
			configs = append(configs, configuration{slices.Sorted(maps.Keys(group)), state})
		}
		if *budget < 0 || remaining < 0 {
			return nil
		}
	}
	return configs
}

// Bound expansion before the upstream evaluator clones blocks. Only root
// defaults and locals derived directly from them are independent of callers.
func expansionContext(bodies map[string]*hclsyntax.Body) *hcl.EvalContext {
	var variables, locals hclsyntax.Blocks
	needsContext := false
	dir := ""
	for path, body := range bodies {
		if dir != "" && dir != filepath.Dir(path) {
			return nil
		}
		dir = filepath.Dir(path)
		for _, b := range body.Blocks {
			switch b.Type {
			case "resource":
				if b.Body.Attributes["count"] != nil || b.Body.Attributes["for_each"] != nil {
					needsContext = true
				}
				for _, child := range b.Body.Blocks {
					if child.Type == "dynamic" {
						needsContext = true
					}
				}
			case "variable":
				if len(b.Labels) == 1 {
					variables = append(variables, b)
				}
			case "locals":
				locals = append(locals, b)
			}
		}
	}
	if !needsContext {
		return nil
	}
	vars := map[string]cty.Value{}
	for _, b := range variables {
		def := b.Body.Attributes["default"]
		if def == nil || !literal(def.Expr, 0) {
			continue
		}
		v, diag := def.Expr.Value(nil)
		if diag.HasErrors() {
			continue
		}
		if t := b.Body.Attributes["type"]; t != nil {
			ty, diag := typeexpr.TypeConstraint(t.Expr)
			if diag.HasErrors() || !(ty.IsPrimitiveType() || ty.IsCollectionType() && ty.ElementType().IsPrimitiveType()) {
				continue
			}
			var err error
			v, err = convert.Convert(v, ty)
			if err != nil {
				continue
			}
		}
		vars[b.Labels[0]] = v
	}
	ctx := &hcl.EvalContext{Variables: map[string]cty.Value{"var": cty.ObjectVal(vars)}, Functions: parser.Functions(nil, "")}
	values := map[string]cty.Value{}
	for _, b := range locals {
		for name, a := range b.Body.Attributes {
			if !expression(a.Expr, 0) {
				continue
			}
			v, diag := a.Expr.Value(ctx)
			if !diag.HasErrors() && v.IsWhollyKnown() && !v.IsNull() {
				values[name] = v
			}
		}
	}
	ctx.Variables["local"] = cty.ObjectVal(values)
	return ctx
}

func expansionSize(a *hclsyntax.Attribute, ctx *hcl.EvalContext, dynamic bool) int {
	if a == nil || !expression(a.Expr, 0) {
		return -1
	}
	v, diag := a.Expr.Value(ctx)
	if diag.HasErrors() || v.IsNull() || !v.IsWhollyKnown() {
		return -1
	}
	ty := v.Type()
	if a.Name == "count" {
		if ty != cty.Number || !v.AsBigFloat().IsInt() {
			return -1
		}
		n, _ := v.AsBigFloat().Int64()
		if n < 0 || n > 64 {
			return -1
		}
		return int(n)
	}
	if ty.IsObjectType() || ty.IsMapType() || ty.Equals(cty.Set(cty.String)) || (dynamic && (ty.IsTupleType() || ty.IsListType())) {
		return v.LengthInt()
	}
	return -1
}

func terraformState(files fstest.MapFS, bodies map[string]*hclsyntax.Body, budget, remaining *int) any {
	ctxVars := expansionContext(bodies)
	dirs := map[string]bool{}
	seen := map[string]bool{}
	parents := map[string]string{}
	calls := map[string]*hclsyntax.Body{}
	required := map[string][]string{}
	for path, body := range bodies {
		if filepath.Ext(path) == ".tfvars" {
			// Trivy only applies variable files explicitly passed via --tf-vars.
			if len(body.Blocks) != 0 || !staticBody(body, 0) {
				return nil
			}
			continue
		}
		dir := filepath.Dir(path)
		dirs[dir] = true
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
				if b.Body.Attributes["policy"] != nil {
					switch b.Labels[0] {
					case "aws_iam_policy", "aws_iam_group_policy", "aws_iam_user_policy", "aws_iam_role_policy", "aws_ecr_repository_policy", "aws_sqs_queue", "aws_sqs_queue_policy":
					default:
						return nil
					}
				}
				depth = 1
				iteration := b.Body.Attributes["count"]
				if each := b.Body.Attributes["for_each"]; each != nil {
					if iteration != nil {
						return nil
					}
					iteration = each
				}
				if iteration != nil {
					copies = expansionSize(iteration, ctxVars, false)
					if copies < 0 || copies > 64 {
						return nil
					}
					delete(b.Body.Attributes, iteration.Name)
				}
				for _, child := range b.Body.Blocks {
					if child.Type != "dynamic" {
						continue
					}
					if iteration != nil || len(child.Labels) != 1 || !hclsyntax.ValidIdentifier(child.Labels[0]) ||
						len(child.Body.Attributes) != 1 ||
						len(child.Body.Blocks) != 1 || child.Body.Blocks[0].Type != "content" ||
						!staticBody(child.Body.Blocks[0].Body, 2) {
						return nil
					}
					n := expansionSize(child.Body.Attributes["for_each"], ctxVars, true)
					if n < 1 || n > 64 {
						return nil
					}
					copies += n
				}
				if len(files[path].Data)*copies > 1<<20 {
					return nil
				}
				b.Body.Blocks = slices.DeleteFunc(b.Body.Blocks, func(n *hclsyntax.Block) bool { return n.Type == "dynamic" })
			case "data":
				if len(b.Labels) != 2 || !hclsyntax.ValidIdentifier(b.Labels[1]) {
					return nil
				}
				switch b.Labels[0] {
				case "aws_ami", "aws_iam_policy_document":
				case "aws_caller_identity", "aws_region", "aws_partition", "aws_availability_zones", "google_storage_project_service_account", "azurerm_client_config":
					if len(b.Body.Blocks) != 0 {
						return nil
					}
				default:
					return nil
				}
				depth = 1
			case "module":
				name := moduleSource(b)
				if len(b.Labels) != 1 || !hclsyntax.ValidIdentifier(b.Labels[0]) || len(b.Body.Blocks) != 0 ||
					(!strings.HasPrefix(name, "./") && !strings.HasPrefix(name, "../")) {
					return nil
				}
				child := filepath.Join(dir, name)
				if !fs.ValidPath(child) || calls[child] != nil {
					return nil
				}
				parents[child] = dir
				calls[child] = b.Body
				depth = 1
			case "output":
				if len(b.Labels) != 1 || !hclsyntax.ValidIdentifier(b.Labels[0]) || b.Body.Attributes["value"] == nil || len(b.Body.Blocks) != 0 {
					return nil
				}
				depth = 1
			case "terraform":
				if len(b.Labels) != 0 {
					return nil
				}
				for _, nested := range b.Body.Blocks {
					if nested.Type != "required_providers" && nested.Type != "cloud" {
						return nil
					}
				}
			case "variable":
				if t := b.Body.Attributes["type"]; t != nil {
					ty, diags := typeexpr.TypeConstraint(t.Expr)
					if diags.HasErrors() || !(ty.IsPrimitiveType() || ty.IsCollectionType() && ty.ElementType().IsPrimitiveType()) {
						return nil
					}
					delete(b.Body.Attributes, "type")
				}
				if len(b.Labels) != 1 || !hclsyntax.ValidIdentifier(b.Labels[0]) || len(b.Body.Blocks) > 0 {
					return nil
				}
				if b.Body.Attributes["default"] == nil {
					required[dir] = append(required[dir], b.Labels[0])
				}
			case "locals":
				for name := range b.Body.Attributes {
					key := dir + "/locals." + name
					if seen[key] {
						return nil
					}
					seen[key] = true
				}
				depth = 1
				if len(b.Labels) != 0 || len(b.Body.Blocks) > 0 {
					return nil
				}
			case "provider":
				depth = 1
				if len(b.Labels) != 1 {
					return nil
				}
				switch b.Labels[0] {
				case "aws":
					if len(b.Body.Blocks) != 0 {
						return nil
					}
					for name := range b.Body.Attributes {
						if name != "region" {
							return nil
						}
					}
				case "azurerm":
					if len(b.Body.Attributes) != 0 || len(b.Body.Blocks) != 1 || b.Body.Blocks[0].Type != "features" {
						return nil
					}
				default:
					return nil
				}
			default:
				return nil
			}
			*budget -= max(1, copies)
			key := dir + "/" + b.Type + "." + strings.Join(b.Labels, ".")
			if *budget < 0 || seen[key] || !staticBody(b.Body, depth) {
				return nil
			}
			if b.Type != "locals" {
				seen[key] = true
			}
		}
	}
	for dir, names := range required {
		for _, name := range names {
			if calls[dir] == nil || calls[dir].Attributes[name] == nil {
				return nil
			}
		}
	}
	for child := range parents {
		if !dirs[child] {
			return nil
		}
		for dir, depth := child, 0; parents[dir] != ""; dir, depth = parents[dir], depth+1 {
			if depth >= 4 {
				return nil
			}
		}
	}
	var root string
	for dir := range dirs {
		if calls[dir] == nil {
			if root != "" {
				return nil
			}
			root = dir
		}
	}
	if root == "" {
		return nil
	}
	ctx := context.Background()
	p := parser.New(moduleFS{files}, "", parser.OptionWithDownloads(false), parser.OptionStopOnHCLError(true))
	if p.ParseFS(ctx, root) != nil {
		return nil
	}
	modules, err := p.EvaluateAll(ctx)
	if err != nil || len(modules) != len(dirs) {
		return nil
	}
	for _, module := range modules {
		if !dirs[module.ModulePath()] || len(module.Ignores()) != 0 {
			return nil
		}
		delete(dirs, module.ModulePath())
		for _, b := range module.GetBlocks() {
			switch b.Type() {
			case "resource", "module", "locals", "output", "provider", "data":
				if !resolved(b) {
					return nil
				}
			}
		}
	}
	state := adapter.Adapt(modules).ToRego()
	if !compact(state, remaining) {
		return nil
	}
	return state
}
