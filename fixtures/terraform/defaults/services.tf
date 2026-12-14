resource "aws_api_gateway_rest_api" "api" {}
resource "aws_api_gateway_stage" "api" { rest_api_id = aws_api_gateway_rest_api.api.id }
resource "aws_api_gateway_method_settings" "api" { stage_name = aws_api_gateway_stage.api.id }
resource "aws_api_gateway_method" "api" { resource_id = aws_api_gateway_rest_api.api.id }
resource "aws_api_gateway_domain_name" "api" {}
resource "aws_cloudfront_distribution" "cdn" {}
resource "aws_launch_template" "web" {}
data "aws_ami" "web" {}
resource "aws_ecr_repository_policy" "images" { repository = aws_ecr_repository.example.id }
resource "aws_ecs_task_definition" "service" {
  volume {
    efs_volume_configuration {}
  }
}
resource "aws_lb_listener" "web" { load_balancer_arn = aws_lb.example.arn }
resource "aws_emr_security_configuration" "jobs" {}
resource "aws_iam_group" "team" {}
resource "aws_iam_user" "account" { name = "root" }
resource "aws_iam_access_key" "key" { user = aws_iam_user.account.name }
resource "aws_iam_policy" "permissions" {}
resource "aws_sqs_queue_policy" "messages" { queue_url = aws_sqs_queue.example.id }
resource "azurerm_monitor_log_profile" "audit" {}
resource "nifcloud_load_balancer" "web" { load_balancer_port = 443 }
resource "nifcloud_elb" "edge" {}
resource "nifcloud_ssl_certificate" "leaf" {}
