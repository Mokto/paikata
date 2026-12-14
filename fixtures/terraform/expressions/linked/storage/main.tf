variable "enabled" { type = bool }
resource "aws_efs_file_system" "shared" {
  encrypted = var.enabled
}
output "enabled" { value = var.enabled }
