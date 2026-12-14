variable "create" {
  default = true
}

variable "ports" {
  type    = list(number)
  default = [22, 443]
}

variable "volumes" {
  type    = map(bool)
  default = { logs = false, private = true }
}

locals {
  names = toset(keys(var.volumes))
  size  = var.create ? length(var.ports) : 0
}

data "aws_region" "current" {}
