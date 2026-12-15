variable "enabled" { default = true }
variable "copies" { default = 2 }

resource "aws_efs_file_system" "independent" {
  count     = var.enabled && var.copies > 0 ? var.copies : 0
  encrypted = count.index != 0
}
