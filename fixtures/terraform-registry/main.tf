variable "project" { type = string }

resource "random_string" "prefix" {
  length  = 8
  special = false
}

module "archive" {
  source  = "example/archive/google//modules/cold"
  version = "~> 2.0"
  project = var.project
  name    = "store-${random_string.prefix.result}"
  rules   = [{ enabled = true, days = 30 }]
}

output "bucket" { value = module.archive.name }
output "project" { value = var.project }
