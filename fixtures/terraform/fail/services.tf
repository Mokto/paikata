resource "aws_api_gateway_rest_api" "api" { name = "example" }
resource "aws_api_gateway_stage" "api" {
  rest_api_id          = aws_api_gateway_rest_api.api.id
  stage_name           = "prod"
  xray_tracing_enabled = false
  access_log_settings { destination_arn = "" }
}
resource "aws_api_gateway_method_settings" "cached" {
  stage_name = aws_api_gateway_stage.api.stage_name
  settings {
    caching_enabled      = true
    cache_data_encrypted = false
  }
}
resource "aws_api_gateway_method_settings" "other" {
  stage_name = aws_api_gateway_stage.api.stage_name
  settings {
    caching_enabled      = false
    cache_data_encrypted = true
  }
}
resource "aws_api_gateway_resource" "path" { rest_api_id = aws_api_gateway_rest_api.api.id }
resource "aws_api_gateway_method" "get" {
  rest_api_id      = aws_api_gateway_rest_api.api.id
  resource_id      = aws_api_gateway_resource.path.id
  http_method      = "GET"
  authorization    = "NONE"
  api_key_required = false
}
resource "aws_api_gateway_domain_name" "api" { security_policy = "TLS_1_0" }
resource "aws_apigatewayv2_api" "http" { name = "http" }
resource "aws_apigatewayv2_stage" "http" {
  api_id = aws_apigatewayv2_api.http.id
  access_log_settings { destination_arn = "" }
}
resource "aws_apigatewayv2_domain_name" "http" {
  domain_name_configuration { security_policy = "TLS_1_0" }
}

resource "aws_cloudfront_distribution" "cdn" {
  web_acl_id = ""
  logging_config { bucket = "" }
  default_cache_behavior { viewer_protocol_policy = "allow-all" }
  ordered_cache_behavior { viewer_protocol_policy = "allow-all" }
  viewer_certificate { minimum_protocol_version = "TLSv1" }
}

resource "aws_launch_template" "web" {
  user_data = "password=\"SYNTHETIC-DEMO-9876!\""
  metadata_options { http_tokens = "required" }
}
data "aws_ami" "web" {
  most_recent = true
  owners      = []
}

resource "aws_ecr_repository_policy" "images" {
  repository = aws_ecr_repository.example.id
  policy = jsonencode({ Statement = [{
    Effect = "Allow", Principal = "*", Action = ["ecr:GetDownloadUrlForLayer"]
  }] })
}
resource "aws_ecs_task_definition" "service" {
  container_definitions = jsonencode([{
    name = "web"
    environment = [{ name = "DB_PASSWORD", value = "synthetic" }]
  }])
  volume {
    efs_volume_configuration { transit_encryption = "DISABLED" }
  }
}

resource "aws_lb_listener" "web" {
  load_balancer_arn = aws_lb.example.arn
  protocol          = "HTTP"
  default_action { type = "forward" }
}
resource "aws_lb_listener" "tls" {
  load_balancer_arn = aws_lb.example.arn
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
}
resource "aws_emr_security_configuration" "jobs" {
  configuration = jsonencode({
    EncryptionConfiguration = {
      EnableAtRestEncryption    = false
      EnableInTransitEncryption = false
      AtRestEncryptionConfiguration = {
        LocalDiskEncryptionConfiguration = { EncryptionKeyProviderType = "" }
      }
    }
  })
}

resource "aws_iam_group" "team" { name = "team" }
resource "aws_iam_group_policy" "mfa" {
  group = aws_iam_group.team.name
  policy = jsonencode({ Statement = [{
    Effect = "Deny", Action = ["*"], Resource = "*"
    Condition = { Bool = { "aws:SecureTransport" = "false" } }
  }] })
}
resource "aws_iam_user" "account" { name = "root" }
resource "aws_iam_access_key" "key" {
  user   = aws_iam_user.account.name
  status = "Active"
}
resource "aws_iam_user_policy_attachment" "direct" {
  user       = aws_iam_user.account.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
resource "aws_iam_policy" "permissions" {
  policy = jsonencode({ Statement = [
    { Effect = "Allow", Action = ["iam:PassRole", "s3:*"], Resource = "*" },
    { Effect = "Deny", Action = ["s3:DeleteObject"], Resource = "*" },
    { Effect = "Allow", Action = ["s3:Get*", "s3:Put*"], Resource = "*" }
  ] })
}
resource "aws_iam_role" "worker" { name = "worker" }
resource "aws_iam_role_policy" "worker" {
  role = aws_iam_role.worker.name
  policy = jsonencode({ Statement = [{
    Effect = "Allow", Action = ["s3:*", "s3:Put*", "s3:Get*"], Resource = ["*"]
  }] })
}
resource "aws_sqs_queue_policy" "messages" {
  queue_url = aws_sqs_queue.example.id
  policy = jsonencode({ Statement = [{
    Effect = "Allow", Action = ["sqs:*"], Resource = "*"
  }] })
}

resource "azurerm_monitor_log_profile" "audit" {
  categories = ["Action"]
  locations = ["westus"]
  retention_policy {
    enabled = true
    days    = 364
  }
}

resource "nifcloud_load_balancer" "web" {
  load_balancer_port = 443
  ssl_policy_id      = "1"
}
resource "nifcloud_load_balancer_listener" "public" {
  load_balancer_name = nifcloud_load_balancer.web.id
  load_balancer_port = 80
  ssl_policy_name    = "Standard Ciphers D ver1"
}
resource "nifcloud_elb" "edge" {
  protocol = "HTTP"
  network_interface { network_id = "net-COMMON_PRIVATE" }
  network_interface {
    network_id     = "net-COMMON_GLOBAL"
    is_vip_network = true
  }
}
resource "nifcloud_ssl_certificate" "leaf" {
  certificate = <<PEM
-----BEGIN CERTIFICATE-----
MIIBJzCB2qADAgECAhRaQ+XwPqae3is/GvSWlbjCPsCaLTAFBgMrZXAwGjEYMBYG
A1UEAwwPZml4dHVyZS5pbnZhbGlkMB4XDTE5MDEwMTAwMDAwMFoXDTIwMDEwMTAw
MDAwMFowGjEYMBYGA1UEAwwPZml4dHVyZS5pbnZhbGlkMCowBQYDK2VwAyEAAkOn
zhunbb8SS3td9Sb3pAMgaoO2AH7xvkBpjVYZemmjMjAwMB0GA1UdDgQWBBQ3atji
rx+SRYHcDm66hPzEgbNbLzAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBALQXzbyJ
mCFyrhQiSUQVMeyKpJx7/g8Kj14wlmxJR5N5HXe5/492Wi9I22nseD7yns2+Y/ko
VQemf+06v4GLUwM=
-----END CERTIFICATE-----
PEM
}
