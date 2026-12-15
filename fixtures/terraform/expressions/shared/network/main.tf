variable "settings" {
  type    = object({ ports = list(number), names = map(string) })
  default = { ports = [22, 443], names = { api = "API", db = "Database" } }
}

resource "aws_security_group" "service" {
  for_each    = var.settings.names
  description = each.value
  tags        = merge({ Name = lower(each.value) }, { Zone = each.key })
  dynamic "ingress" {
    for_each = var.settings.ports
    content {
      description = "Service access"
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ingress.value == 22 ? ["0.0.0.0/0"] : ["10.0.0.0/8"]
    }
  }
}
