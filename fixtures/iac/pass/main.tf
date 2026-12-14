resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size = 8
  encrypted = true
  kms_key_id = "alias/team-key"
}
resource "aws_efs_file_system" "files" {
  encrypted = true
}
resource "aws_kms_key" "records" {
  enable_key_rotation = true
}
resource "aws_sqs_queue" "pending" {
  sqs_managed_sse_enabled = true
}
resource "aws_sqs_queue" "jobs" {
  kms_master_key_id = "alias/team-key"
}
