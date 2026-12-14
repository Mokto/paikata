resource "aws_ebs_volume" "example" {
  encrypted = false
  kms_key_id = ""
}
resource "aws_efs_file_system" "example" {
  encrypted = false
}
resource "aws_kms_key" "example" {
  enable_key_rotation = false
}
resource "aws_kms_key" "sign" {
  key_usage = "SIGN_VERIFY"
}
resource "aws_sqs_queue" "example" {
  kms_master_key_id = ""
}
resource "aws_sqs_queue" "alias" {
  kms_master_key_id = "alias/aws/sqs"
}
resource "aws_sns_topic" "example" {
  kms_master_key_id = ""
}
resource "aws_sns_topic" "alias" {
  kms_master_key_id = "alias/aws/sns"
}
resource "aws_secretsmanager_secret" "example" {
  kms_key_id = "alias/aws/secretsmanager"
}
resource "aws_cloudwatch_log_group" "example" {
  kms_key_id = ""
}
resource "aws_cloudtrail" "example" {
  is_multi_region_trail = false
  enable_log_file_validation = false
  kms_key_id = ""
  cloud_watch_logs_group_arn = ""
}
resource "aws_kinesis_stream" "example" {
  encryption_type = "NONE"
  kms_key_id = "key"
}
resource "aws_mq_broker" "example" {
  publicly_accessible = true
  logs {
    audit = false
    general = false
  }
}
resource "aws_lambda_function" "example" {
  function_name = "fn"
  tracing_config { mode = "PassThrough" }
}
resource "aws_lambda_permission" "example" {
  function_name = aws_lambda_function.example.function_name
  principal = "s3.amazonaws.com"
  source_arn = ""
}
resource "aws_ecs_cluster" "example" {
  setting {
    name = "containerInsights"
    value = "disabled"
  }
}
resource "aws_ecr_repository" "example" {
  image_scanning_configuration { scan_on_push = false }
  image_tag_mutability = "MUTABLE"
  encryption_configuration {
    encryption_type = "KMS"
    kms_key = ""
  }
}
resource "aws_eks_cluster" "example" {
  enabled_cluster_log_types = []
  encryption_config {
    resources = ["secrets"]
    provider { key_arn = "" }
  }
  vpc_config {
    endpoint_public_access = true
    public_access_cidrs = ["0.0.0.0/0"]
  }
}
resource "aws_dynamodb_table" "example" {
  point_in_time_recovery { enabled = false }
  server_side_encryption {
    enabled = true
    kms_key_arn = "alias/aws/dynamodb"
  }
}
resource "aws_dax_cluster" "example" {
  server_side_encryption { enabled = false }
  point_in_time_recovery { enabled = false }
}
resource "aws_docdb_cluster" "example" {
  storage_encrypted = false
  enabled_cloudwatch_logs_exports = []
  kms_key_id = ""
}
resource "aws_neptune_cluster" "example" {
  storage_encrypted = false
  enable_cloudwatch_logs_exports = []
  kms_key_arn = ""
}
resource "aws_db_instance" "example" {
  storage_encrypted = false
  publicly_accessible = true
  deletion_protection = false
  iam_database_authentication_enabled = false
  performance_insights_enabled = false
  engine = "postgres"
  backup_retention_period = 1
  performance_insights_kms_key_id = "key"
}
resource "aws_db_instance" "insights" {
  performance_insights_enabled = true
  performance_insights_kms_key_id = ""
  storage_encrypted = true
  deletion_protection = true
  backup_retention_period = 2
}
resource "aws_rds_cluster" "example" {
  deletion_protection = false
  storage_encrypted = false
  kms_key_id = "key"
  backup_retention_period = 1
}
resource "aws_workspaces_workspace" "example" {
  root_volume_encryption_enabled = false
  user_volume_encryption_enabled = false
}
resource "aws_iam_account_password_policy" "example" {
  require_lowercase_characters = false
  require_uppercase_characters = false
  require_numbers = false
  require_symbols = false
  minimum_password_length = 13
  max_password_age = 91
  password_reuse_prevention = 4
}
resource "aws_subnet" "example" {
  map_public_ip_on_launch = true
}
resource "aws_instance" "example" {
  user_data = "password=\"SYNTHETIC-DEMO-9876!\""
  metadata_options { http_tokens = "optional" }
  root_block_device { encrypted = false }
  ebs_block_device { encrypted = false }
}
resource "aws_default_vpc" "example" {}
resource "aws_codebuild_project" "example" {
  artifacts {
    type = "S3"
    encryption_disabled = true
  }
}
resource "aws_config_configuration_aggregator" "example" {
  account_aggregation_source { all_regions = false }
}
resource "aws_security_group" "example" {
  description = "Managed by Terraform"
  ingress {
    protocol = "tcp"
    from_port = 22
    to_port = 22
    cidr_blocks = ["0.0.0.0/0"]
    description = ""
  }
  egress {
    protocol = "-1"
    cidr_blocks = ["0.0.0.0/0"]
    description = "internal"
  }
}
resource "aws_s3_bucket" "example" {
  bucket = "store.example"
  acl = "public-read"
  versioning { enabled = false }
  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        kms_master_key_id = ""
        sse_algorithm = "aws:kms"
      }
    }
  }
}
resource "aws_cloudtrail" "events" {
  s3_bucket_name = aws_s3_bucket.example.bucket
  is_multi_region_trail = true
  enable_log_file_validation = true
  kms_key_id = "key"
  cloud_watch_logs_group_arn = "logs"
}
resource "aws_athena_database" "example" {
  encryption_configuration { encryption_option = "" }
}
resource "aws_athena_workgroup" "example" {
  configuration {
    enforce_workgroup_configuration = false
    result_configuration {
      encryption_configuration { encryption_option = "" }
    }
  }
}
resource "aws_elasticache_replication_group" "example" {
  at_rest_encryption_enabled = false
  transit_encryption_enabled = false
}
resource "aws_elasticache_cluster" "example" {
  engine = "redis"
  node_type = "cache.t2.micro"
  snapshot_retention_limit = 0
}
resource "aws_elasticache_security_group" "example" {
  description = ""
}
resource "aws_network_acl" "example" {}
resource "aws_network_acl_rule" "example" {
  network_acl_id = aws_network_acl.example.id
  rule_action = "allow"
  protocol = "-1"
  cidr_block = "0.0.0.0/0"
}
resource "aws_launch_configuration" "example" {
  user_data = "password=\"SYNTHETIC-DEMO-9876!\""
  metadata_options { http_tokens = "optional" }
  associate_public_ip_address = true
  root_block_device { encrypted = false }
}
resource "aws_lb" "example" {
  internal = false
  drop_invalid_header_fields = false
  load_balancer_type = "application"
}
resource "aws_opensearch_domain" "example" {
  encrypt_at_rest { enabled = false }
  node_to_node_encryption { enabled = false }
  domain_endpoint_options {
    enforce_https = false
    tls_security_policy = "Policy-Min-TLS-1-0-2019-07"
  }
  log_publishing_options {
    log_type = "AUDIT_LOGS"
    enabled = false
  }
}
resource "aws_msk_cluster" "example" {
  encryption_info {
    encryption_in_transit { client_broker = "PLAINTEXT" }
  }
  logging_info {
    broker_logs {
      s3 { enabled = false }
    }
  }
}
resource "aws_redshift_cluster" "example" {
  encrypted = false
  kms_key_id = "key"
  cluster_subnet_group_name = ""
}
resource "aws_redshift_security_group" "example" {
  description = ""
}
