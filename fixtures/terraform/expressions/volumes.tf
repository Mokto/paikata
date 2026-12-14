resource "aws_ebs_volume" "example" {
  count = 2
  encrypted = var.secure
  kms_key_id = aws_kms_key.key.id
}
resource "aws_efs_file_system" "disabled" {
  count = 0
}
resource "aws_efs_file_system" "each" {
  for_each = { a = false, b = true }
  encrypted = each.value
}
