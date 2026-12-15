module "backup" {
  source  = "../storage"
  enabled = true
}
resource "aws_ebs_volume" "example" {
  encrypted = !module.backup.enabled
}
