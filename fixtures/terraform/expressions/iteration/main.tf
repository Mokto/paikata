resource "aws_efs_file_system" "copies" {
  count          = local.size
  encrypted      = count.index != 0
  creation_token = data.aws_region.current.name
}

resource "aws_efs_file_system" "absent" {
  count     = var.create ? 0 : 1
  encrypted = false
}

resource "aws_ebs_volume" "logs" {
  for_each  = local.names
  encrypted = lookup(var.volumes, each.key)
}

resource "aws_security_group" "service" {
  description = "Service"
  dynamic "ingress" {
    for_each = var.ports
    content {
      description = "Service access"
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ingress.value == 22 ? ["0.0.0.0/0"] : ["10.0.0.0/8"]
    }
  }
}
