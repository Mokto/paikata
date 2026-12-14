variable "enabled" { default = true }

resource "aws_efs_file_system" "independent" {
  count     = var.enabled ? 1 : 0
  encrypted = false
}
