resource "aws_ebs_volume" "example" {
  encrypted = true
  kms_key_id = "key"
}
resource "aws_efs_file_system" "example" {
  encrypted = true
}
resource "aws_kms_key" "example" {
  enable_key_rotation = true
}
resource "aws_kms_key" "sign" {
  key_usage = "SIGN_VERIFY"
}
resource "aws_sqs_queue" "example" {
  kms_master_key_id = "key"
}
resource "aws_sqs_queue" "alias" {
  kms_master_key_id = "key"
}
resource "aws_sns_topic" "example" {
  kms_master_key_id = "key"
}
resource "aws_sns_topic" "alias" {
  kms_master_key_id = "key"
}
resource "aws_secretsmanager_secret" "example" {
  kms_key_id = "key"
}
resource "aws_cloudwatch_log_group" "example" {
  kms_key_id = "key"
}
resource "aws_cloudtrail" "example" {
  is_multi_region_trail = true
  enable_log_file_validation = true
  kms_key_id = "key"
  cloud_watch_logs_group_arn = "key"
}
resource "aws_kinesis_stream" "example" {
  encryption_type = "KMS"
  kms_key_id = "key"
}
resource "aws_mq_broker" "example" {
  publicly_accessible = false
  logs {
    audit = true
    general = true
  }
}
resource "aws_lambda_function" "example" {
  function_name = "fn"
  tracing_config { mode = "Active" }
}
resource "aws_lambda_permission" "example" {
  function_name = aws_lambda_function.example.function_name
  principal = "s3.amazonaws.com"
  source_arn = "key"
}
resource "aws_ecs_cluster" "example" {
  setting {
    name = "containerInsights"
    value = "enabled"
  }
}
resource "aws_ecr_repository" "example" {
  image_scanning_configuration { scan_on_push = true }
  image_tag_mutability = "IMMUTABLE"
  encryption_configuration {
    encryption_type = "KMS"
    kms_key = "key"
  }
}
resource "aws_eks_cluster" "example" {
  enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]
  encryption_config {
    resources = ["secrets"]
    provider { key_arn = "key" }
  }
  vpc_config {
    endpoint_public_access = false
    public_access_cidrs = ["0.0.0.0/0"]
  }
}
resource "aws_dynamodb_table" "example" {
  point_in_time_recovery { enabled = true }
  server_side_encryption {
    enabled = true
    kms_key_arn = "key"
  }
}
resource "aws_dax_cluster" "example" {
  server_side_encryption { enabled = true }
  point_in_time_recovery { enabled = true }
}
resource "aws_docdb_cluster" "example" {
  storage_encrypted = true
  enabled_cloudwatch_logs_exports = ["audit"]
  kms_key_id = "key"
}
resource "aws_neptune_cluster" "example" {
  storage_encrypted = true
  enable_cloudwatch_logs_exports = ["audit"]
  kms_key_arn = "key"
}
resource "aws_db_instance" "example" {
  storage_encrypted = true
  publicly_accessible = false
  deletion_protection = true
  iam_database_authentication_enabled = true
  performance_insights_enabled = true
  engine = "postgres"
  backup_retention_period = 2
  performance_insights_kms_key_id = "key"
}
resource "aws_db_instance" "insights" {
  performance_insights_enabled = true
  performance_insights_kms_key_id = "key"
  storage_encrypted = true
  deletion_protection = true
  backup_retention_period = 2
}
resource "aws_rds_cluster" "example" {
  deletion_protection = true
  storage_encrypted = true
  kms_key_id = "key"
  backup_retention_period = 2
}
resource "aws_workspaces_workspace" "example" {
  root_volume_encryption_enabled = true
  user_volume_encryption_enabled = true
}
resource "aws_iam_account_password_policy" "example" {
  require_lowercase_characters = true
  require_uppercase_characters = true
  require_numbers = true
  require_symbols = true
  minimum_password_length = 14
  max_password_age = 90
  password_reuse_prevention = 5
}
resource "aws_subnet" "example" {
  map_public_ip_on_launch = false
}
resource "aws_instance" "example" {
  user_data = "echo demo"
  metadata_options { http_tokens = "required" }
  root_block_device { encrypted = true }
  ebs_block_device { encrypted = true }
}
resource "aws_vpc" "example" {}
resource "aws_flow_log" "example" {
  vpc_id = aws_vpc.example.id
}
resource "aws_codebuild_project" "example" {
  artifacts {
    type = "S3"
    encryption_disabled = false
  }
}
resource "aws_config_configuration_aggregator" "example" {
  account_aggregation_source { all_regions = true }
}
resource "aws_security_group" "example" {
  description = "internal"
  ingress {
    protocol = "tcp"
    from_port = 22
    to_port = 22
    cidr_blocks = ["10.0.0.0/8"]
    description = "internal"
  }
  egress {
    protocol = "-1"
    cidr_blocks = ["10.0.0.0/8"]
    description = "internal"
  }
}
resource "aws_s3_bucket" "example" {
  bucket = "store-example"
  acl = "private"
  versioning { enabled = true }
  logging { target_bucket = "archive" }
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        kms_master_key_id = "key"
        sse_algorithm = "aws:kms"
      }
    }
  }
}
resource "aws_s3_bucket_public_access_block" "example" {
  block_public_acls = true
  block_public_policy = true
  ignore_public_acls = true
  restrict_public_buckets = true
  bucket = aws_s3_bucket.example.id
}
resource "aws_cloudtrail" "events" {
  s3_bucket_name = aws_s3_bucket.example.bucket
  is_multi_region_trail = true
  enable_log_file_validation = true
  kms_key_id = "key"
  cloud_watch_logs_group_arn = "logs"
}
resource "aws_athena_database" "example" {
  encryption_configuration { encryption_option = "SSE_KMS" }
}
resource "aws_athena_workgroup" "example" {
  configuration {
    enforce_workgroup_configuration = true
    result_configuration {
      encryption_configuration { encryption_option = "SSE_KMS" }
    }
  }
}
resource "aws_elasticache_replication_group" "example" {
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
}
resource "aws_elasticache_cluster" "example" {
  engine = "redis"
  node_type = "cache.t2.micro"
  snapshot_retention_limit = 1
}
resource "aws_elasticache_security_group" "example" {
  description = "internal"
}
resource "aws_network_acl" "example" {}
resource "aws_network_acl_rule" "example" {
  network_acl_id = aws_network_acl.example.id
  rule_action = "allow"
  protocol = "tcp"
  cidr_block = "10.0.0.0/8"
}
resource "aws_launch_configuration" "example" {
  user_data = "echo demo"
  metadata_options { http_tokens = "required" }
  associate_public_ip_address = false
  root_block_device { encrypted = true }
}
resource "aws_lb" "example" {
  internal = true
  drop_invalid_header_fields = true
  load_balancer_type = "application"
}
resource "aws_opensearch_domain" "example" {
  encrypt_at_rest { enabled = true }
  node_to_node_encryption { enabled = true }
  domain_endpoint_options {
    enforce_https = true
    tls_security_policy = "Policy-Min-TLS-1-2-2019-07"
  }
  log_publishing_options {
    log_type = "AUDIT_LOGS"
    enabled = true
  }
}
resource "aws_msk_cluster" "example" {
  encryption_info {
    encryption_at_rest_kms_key_arn = "key"
    encryption_in_transit { client_broker = "TLS" }
  }
  logging_info {
    broker_logs {
      s3 { enabled = true }
    }
  }
}
resource "aws_redshift_cluster" "example" {
  encrypted = true
  kms_key_id = "key"
  cluster_subnet_group_name = "key"
}
