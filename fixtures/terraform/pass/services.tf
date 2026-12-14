resource "aws_api_gateway_rest_api" "api" { name = "example" }
resource "aws_api_gateway_stage" "api" {
  rest_api_id          = aws_api_gateway_rest_api.api.id
  stage_name           = "prod"
  xray_tracing_enabled = true
  access_log_settings { destination_arn = "logs" }
}
resource "aws_api_gateway_method_settings" "cached" {
  stage_name = aws_api_gateway_stage.api.stage_name
  settings {
    caching_enabled      = true
    cache_data_encrypted = true
  }
}
resource "aws_api_gateway_method_settings" "other" {
  stage_name = aws_api_gateway_stage.api.stage_name
  settings {
    caching_enabled      = true
    cache_data_encrypted = true
  }
}
resource "aws_api_gateway_resource" "path" { rest_api_id = aws_api_gateway_rest_api.api.id }
resource "aws_api_gateway_method" "get" {
  rest_api_id      = aws_api_gateway_rest_api.api.id
  resource_id      = aws_api_gateway_resource.path.id
  http_method      = "GET"
  authorization    = "NONE"
  api_key_required = true
}
resource "aws_api_gateway_domain_name" "api" { security_policy = "TLS_1_2" }
resource "aws_apigatewayv2_api" "http" { name = "http" }
resource "aws_apigatewayv2_stage" "http" {
  api_id = aws_apigatewayv2_api.http.id
  access_log_settings { destination_arn = "logs" }
}
resource "aws_apigatewayv2_domain_name" "http" {
  domain_name_configuration { security_policy = "TLS_1_2" }
}

resource "aws_cloudfront_distribution" "cdn" {
  web_acl_id = "web"
  logging_config { bucket = "logs" }
  default_cache_behavior { viewer_protocol_policy = "https-only" }
  ordered_cache_behavior { viewer_protocol_policy = "redirect-to-https" }
  viewer_certificate { minimum_protocol_version = "TLSv1.2_2021" }
}

resource "aws_launch_template" "web" {
  user_data = "welcome"
  metadata_options { http_tokens = "required" }
}
data "aws_ami" "web" {
  most_recent = true
  owners      = ["self"]
}

resource "aws_ecr_repository_policy" "images" {
  repository = aws_ecr_repository.example.id
  policy = jsonencode({ Statement = [{
    Effect = "Allow", Principal = "arn:aws:iam::111122223333:root", Action = ["ecr:GetDownloadUrlForLayer"]
  }] })
}
resource "aws_ecs_task_definition" "service" {
  container_definitions = jsonencode([{
    name = "web"
    environment = [{ name = "TOKEN_TYPE", value = "synthetic" }]
  }])
  volume {
    efs_volume_configuration { transit_encryption = "ENABLED" }
  }
}

resource "aws_lb_listener" "web" {
  load_balancer_arn = aws_lb.example.arn
  protocol          = "HTTP"
  default_action { type = "redirect" }
}
resource "aws_lb_listener" "tls" {
  load_balancer_arn = aws_lb.example.arn
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
resource "aws_emr_security_configuration" "jobs" {
  configuration = jsonencode({
    EncryptionConfiguration = {
      EnableAtRestEncryption    = true
      EnableInTransitEncryption = true
      AtRestEncryptionConfiguration = {
        LocalDiskEncryptionConfiguration = { EncryptionKeyProviderType = "AwsKms" }
      }
    }
  })
}

resource "aws_iam_group" "team" { name = "team" }
resource "aws_iam_group_policy" "mfa" {
  group = aws_iam_group.team.name
  policy = jsonencode({ Statement = [{
    Effect = "Deny", Action = ["*"], Resource = "*"
    Condition = { Bool = { "aws:MultiFactorAuthPresent" = "false" } }
  }] })
}
resource "aws_iam_user" "account" { name = "root" }
resource "aws_iam_access_key" "key" {
  user   = aws_iam_user.account.name
  status = "Inactive"
}
resource "aws_iam_user_policy_attachment" "direct" {
  user       = "unrelated"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
resource "aws_iam_policy" "permissions" {
  policy = jsonencode({ Statement = [
    { Effect = "Allow", Action = ["iam:PassRole", "s3:*"], Resource = "*" },
    { Effect = "Deny", Action = ["iam:PassRole", "s3:*"], Resource = "*" },
    { Effect = "Allow", Action = ["s3:Get*", "s3:Put*"], Resource = "arn:aws:s3:::example/*" }
  ] })
}
resource "aws_iam_role" "worker" { name = "worker" }
resource "aws_iam_role_policy" "worker" {
  role = aws_iam_role.worker.name
  policy = jsonencode({ Statement = [{
    Effect = "Allow", Action = ["s3:Get*"], Resource = "*"
  }, {
    Effect = "Allow", Action = ["s3:Put*"], Resource = ["*"]
  }, {
    Effect = "Deny", Action = ["s3:Get*", "s3:Put*"], Resource = "*"
  }] })
}
resource "aws_sqs_queue_policy" "messages" {
  queue_url = aws_sqs_queue.example.id
  policy = jsonencode({ Statement = [{
    Effect = "Allow", Action = ["sqs:SendMessage"], Resource = "*"
  }] })
}

resource "azurerm_monitor_log_profile" "audit" {
  categories = ["Write", "Action", "Delete"]
  locations = [
    "asia", "asiapacific", "australia", "australiacentral", "australiacentral2",
    "australiaeast", "australiasoutheast", "brazil", "brazilsouth", "brazilsoutheast",
    "canada", "canadacentral", "canadaeast", "centralindia", "centralus",
    "centraluseuap", "centralusstage", "eastasia", "eastasiastage", "eastus",
    "eastus2", "eastus2euap", "eastus2stage", "eastusstage", "europe",
    "francecentral", "francesouth", "germanynorth", "germanywestcentral", "global",
    "india", "japan", "japaneast", "japanwest", "jioindiacentral",
    "jioindiawest", "koreacentral", "koreasouth", "northcentralus", "northcentralusstage",
    "northeurope", "norwayeast", "norwaywest", "southafricanorth", "southafricawest",
    "southcentralus", "southcentralusstage", "southeastasia", "southeastasiastage", "southindia",
    "swedencentral", "swedensouth", "switzerlandnorth", "switzerlandwest", "uaecentral",
    "uaenorth", "uk", "uksouth", "ukwest", "unitedstates",
    "westcentralus", "westeurope", "westindia", "westus", "westus2",
    "westus2stage", "westus3", "westusstage",
  ]
  retention_policy {
    enabled = true
    days    = 365
  }
}

resource "nifcloud_load_balancer" "web" {
  load_balancer_port = 443
  ssl_policy_id      = "4"
}
resource "nifcloud_load_balancer_listener" "public" {
  load_balancer_name = nifcloud_load_balancer.web.id
  load_balancer_port = 443
  ssl_policy_name    = "Standard Ciphers D ver1"
}
resource "nifcloud_elb" "edge" {
  protocol = "HTTP"
  network_interface { network_id = "isolated" }
  network_interface {
    network_id     = "net-COMMON_GLOBAL"
    is_vip_network = false
  }
}
resource "nifcloud_ssl_certificate" "leaf" {
  certificate = <<PEM
-----BEGIN CERTIFICATE-----
MIIBKTCB3KADAgECAhQiw0d6eJViXHQ34J9mZ5N76kS5NDAFBgMrZXAwGjEYMBYG
A1UEAwwPZml4dHVyZS5pbnZhbGlkMCAXDTE5MDEwMTAwMDAwMFoYDzIxMjAwMTAx
MDAwMDAwWjAaMRgwFgYDVQQDDA9maXh0dXJlLmludmFsaWQwKjAFBgMrZXADIQC+
sNbevM3q3m4FfgTyyU7+re7v+CQVXrvlSDv59ib5a6MyMDAwHQYDVR0OBBYEFKBK
WO5aO+cM57Lgq0OxodJPOwvoMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EAjaDg
MgwVnhDzDxTSqnnQYorO8AXU+hSc7ikVbkHOYA1vXQ7PTvnCUj+j/LQ7ktomQldf
K23Yj6zkuSv1CGfXBA==
-----END CERTIFICATE-----
PEM
}
