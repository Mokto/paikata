variable "enabled" { type = bool }

resource "aws_efs_file_system" "copies" {
  count     = 2
  encrypted = var.enabled || count.index == 1
}

output "enabled" { value = var.enabled }
