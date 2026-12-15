variable "enabled" { default = true }

resource "aws_efs_file_system" "example" {
  for_each  = var.enabled ? aws_efs_file_system.seed : {}
  encrypted = each.key == "private"
}

resource "aws_efs_file_system" "seed" {
  for_each  = { private = true, logs = true }
  encrypted = true
}
resource "aws_api_gateway_rest_api" "example" { name = "test" }
resource "aws_api_gateway_stage" "example" {
  rest_api_id = aws_api_gateway_rest_api.example.id
  stage_name = "test"
}
resource "aws_api_gateway_method" "example" {
  rest_api_id = aws_api_gateway_rest_api.example.id
  authorization = "NONE"
}
resource "aws_api_gateway_domain_name" "example" { security_policy = "TLS_1_0" }
resource "aws_cloudfront_distribution" "example" {
  default_cache_behavior { viewer_protocol_policy = "allow-all" }
  viewer_certificate { minimum_protocol_version = "TLSv1" }
}
resource "aws_launch_template" "example" {}
data "aws_ami" "example" { name_regex = basename(path.cwd) }
resource "aws_ecs_task_definition" "example" {
  volume {
    efs_volume_configuration { transit_encryption = "DISABLED" }
  }
}
resource "aws_ecr_repository" "example" {}
resource "aws_lb" "example" {}
resource "aws_lb_listener" "example" {
  load_balancer_arn = aws_lb.example.arn
  protocol = "HTTP"
}
resource "aws_emr_security_configuration" "example" { configuration = "{}" }
resource "aws_iam_group" "example" { name = "team" }
resource "aws_sqs_queue" "example" {}
resource "azurerm_monitor_log_profile" "example" {
  categories = ["Action"]
  locations = ["westus"]
}
resource "nifcloud_elb" "example" {
  network_interface { network_id = "net-COMMON_PRIVATE" }
}
resource "nifcloud_ssl_certificate" "example" {}
