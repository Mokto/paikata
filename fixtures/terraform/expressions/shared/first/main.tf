module "open" {
  source  = "../storage"
  enabled = false
}
module "closed" {
  source  = "../storage"
  enabled = true
}
resource "aws_ebs_volume" "example" {
  encrypted = module.open.enabled
}
