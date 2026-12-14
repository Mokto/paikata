variable "secure" { default = false }
locals { rotation = true }
provider "aws" { region = "us-west-2" }
resource "aws_kms_key" "key" {
  enable_key_rotation = local.rotation
}
